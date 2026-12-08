#!/usr/bin/env python3
"""
wifi_scanner.py — Escáner y auditor de redes Wi-Fi para Windows (usa netsh)

Funciones:
  · Escaneo por BSSID (cada punto de acceso es una fila, no solo cada SSID)
  · Compatible con Windows en español e inglés
  · Historial persistente (JSON Lines, con rotación automática)
  · Exportación a JSON / CSV / reporte HTML autocontenido (escritura atómica)
  · Monitor continuo: redes nuevas, perdidas, cambios de canal/seguridad, alertas sonoras
    y registro de eventos en JSON Lines
  · Análisis de canales con recomendación basada en interferencia real
  · Auditoría de seguridad: WEP/WPA, redes abiertas, posibles gemelos maliciosos (evil twin)
    y detección de APs no reconocidos contra una línea base propia
  · Información de la conexión actual y perfiles Wi-Fi guardados (sin leer contraseñas)
  · Tendencia de señal y comparación de escaneos del historial
  · Fabricante por MAC (base OUI de la IEEE) y distancia estimada
  · Salida JSON por stdout para integrarlo con otras herramientas

Uso responsable: solo realiza escaneo pasivo (lo mismo que ve el selector Wi-Fi de Windows).
No captura tráfico, no inyecta paquetes y no extrae contraseñas.

Ejemplos:
  python wifi_scanner.py
  python wifi_scanner.py --canales --banda 2.4
  python wifi_scanner.py --solo-seguras --min-senal 50 --ordenar canal
  python wifi_scanner.py --auditoria
  python wifi_scanner.py --filtrar-ssid MiRed --guardar-linea-base confiables.json
  python wifi_scanner.py --auditoria --linea-base confiables.json
  python wifi_scanner.py --conexion
  python wifi_scanner.py --tendencia MiRed
  python wifi_scanner.py --exportar-html reporte.html --fabricante
  python wifi_scanner.py --monitor --intervalo 15 --alertar --log-eventos eventos.jsonl
"""

from __future__ import annotations

import argparse
import csv
import html
import http.client
import io
import json
import logging
import math
import os
import re
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.request
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field, fields
from datetime import datetime
from pathlib import Path
from typing import Optional, Sequence

__version__ = "2.0.1"

logger = logging.getLogger("wifi_scanner")

# ──────────────────────────────────────────────
# Constantes
# ──────────────────────────────────────────────
APP_DIR = Path.home() / ".wifi_scanner"
HISTORIAL_FILE = APP_DIR / "historial.jsonl"
MAX_ESCANEOS_HISTORIAL = 500
NETSH_TIMEOUT = 20  # segundos
SSID_OCULTO = "[Red Oculta]"

OUI_FILE = APP_DIR / "oui.csv"
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
MAX_OUI_BYTES = 32 * 1024 * 1024

# Modelo log-distancia para la distancia estimada (orientativa, no una medición):
POTENCIA_TX_DBM = 20.0      # potencia de transmisión típica de un router doméstico
EXPONENTE_PERDIDA = 3.0     # ~2 en espacio abierto, 3-4 en interiores con paredes

COLORES = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "verde": "\033[92m",
    "amarillo": "\033[93m",
    "rojo": "\033[91m",
    "cyan": "\033[96m",
    "gris": "\033[90m",
}


# ──────────────────────────────────────────────
# Utilidades
# ──────────────────────────────────────────────
def _normalizar(texto: str) -> str:
    """Minúsculas, sin tildes y con espacios colapsados (para comparar claves de netsh)."""
    sin_tildes = "".join(
        c for c in unicodedata.normalize("NFD", texto) if unicodedata.category(c) != "Mn"
    )
    return re.sub(r"\s+", " ", sin_tildes).strip().lower()


def _a_int(texto: str) -> Optional[int]:
    digitos = re.sub(r"\D", "", texto)
    return int(digitos) if digitos else None


def _recortar(texto: str, largo: int) -> str:
    return texto if len(texto) <= largo else texto[: largo - 1] + "…"


def _primera_linea(texto: str) -> str:
    return next((ln.strip() for ln in texto.splitlines() if ln.strip()), "")


def _limpiar(texto: str) -> str:
    """Neutraliza caracteres de control y marcas bidi en textos que controla un tercero (SSID)."""
    return "".join(
        "\ufffd"
        if unicodedata.category(c) == "Cc" or "\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069"
        else c
        for c in texto
    )


def _codepage_oem() -> str:
    """netsh imprime en la página de códigos OEM de la consola (cp850, cp437…), no en UTF-8."""
    try:
        import ctypes

        return f"cp{ctypes.windll.kernel32.GetOEMCP()}"  # type: ignore[attr-defined]
    except Exception:
        return "utf-8"


def _escribir_atomico(path: Path | str, contenido: str, encoding: str = "utf-8", newline: Optional[str] = None):
    """Escribe a un temporal y reemplaza el destino, para no dejar archivos a medias."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding=encoding, newline=newline) as f:
            f.write(contenido)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _habilitar_ansi() -> bool:
    """Activa secuencias ANSI en la consola de Windows 10+. Devuelve False si no se pudo."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        modo = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(modo)):
            return False
        return bool(kernel32.SetConsoleMode(handle, modo.value | 0x0004))  # VT processing
    except Exception:
        return False


def _configurar_consola(usar_color: bool):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        except (AttributeError, ValueError, OSError):
            pass
    color_ok = (
        usar_color
        and sys.stdout.isatty()
        and not os.environ.get("NO_COLOR")
        and _habilitar_ansi()
    )
    if not color_ok:
        for k in COLORES:
            COLORES[k] = ""


def _es_mac_local(mac: str) -> bool:
    """
    Bit «localmente administrado» del primer octeto: la MAC es virtual o aleatoria
    (redes de invitados, SSIDs múltiples en un mismo router) y su prefijo no identifica al fabricante.
    """
    try:
        return bool(int(mac.replace("-", ":").split(":")[0], 16) & 0b10)
    except (ValueError, IndexError):
        return False


_BLOQUES = "▁▂▃▄▅▆▇█"


def _sparkline(valores: Sequence[Optional[int]], ancho: int = 40) -> str:
    """Mini gráfico Unicode de una serie 0-100. None = no visto en ese escaneo."""
    if len(valores) > ancho:
        paso = len(valores) / ancho
        valores = [valores[int(i * paso)] for i in range(ancho)]
    salida = []
    for v in valores:
        if v is None:
            salida.append("·")
        else:
            salida.append(_BLOQUES[min(max(v, 0), 100) * (len(_BLOQUES) - 1) // 100])
    return "".join(salida)


def _beep():
    """Aviso sonoro: winsound en Windows, campana de terminal en el resto."""
    try:
        import winsound

        winsound.Beep(1000, 300)
    except Exception:
        print("\a", end="", flush=True)


# ──────────────────────────────────────────────
# Modelo de datos (una fila = un punto de acceso / BSSID)
# ──────────────────────────────────────────────
_RE_GHZ = re.compile(r"(\d+(?:[.,]\d+)?)\s*ghz", re.IGNORECASE)


@dataclass
class RedWiFi:
    ssid: str
    bssid: str = "N/A"
    señal: int = 0                    # porcentaje 0-100 (calidad según Windows)
    canal: Optional[int] = None
    seguridad: str = "N/A"            # autenticación según netsh (WPA2-Personal, etc.)
    cifrado: str = "N/A"              # CCMP, TKIP, WEP, Ninguno…
    tipo_radio: str = "N/A"           # 802.11n / ac / ax
    banda: str = ""                   # "2.4 GHz" / "5 GHz" / "6 GHz"
    fabricante: str = ""              # fabricante según la base OUI (opcional)
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))

    def __post_init__(self):
        self.banda = self._normalizar_banda(self.banda, self.canal)

    @staticmethod
    def _normalizar_banda(banda: str, canal: Optional[int]) -> str:
        """Usa la banda informada por netsh si existe; si no, la infiere del canal."""
        m = _RE_GHZ.search(banda or "")
        if m:
            return f"{m.group(1).replace(',', '.')} GHz"
        if canal is None:
            return "Desconocida"
        return "2.4 GHz" if canal <= 14 else "5 GHz"

    @property
    def calidad(self) -> str:
        if self.señal >= 80:
            return "Excelente"
        if self.señal >= 60:
            return "Buena"
        if self.señal >= 40:
            return "Regular"
        return "Débil"

    @property
    def dbm(self) -> int:
        """Aproximación estándar de Windows: dBm = porcentaje/2 − 100."""
        return round(self.señal / 2 - 100)

    @property
    def nivel_seguridad(self) -> str:
        auth, cif = self.seguridad.upper(), self.cifrado.upper()
        if "WPA3" in auth or "SAE" in auth:
            return "WPA3"
        if "WPA2" in auth:
            return "WPA2"
        if "WPA" in auth:
            return "WPA"
        if "WEP" in auth or "WEP" in cif:   # WEP aparece como Autenticación "Open" + Cifrado "WEP"
            return "WEP"
        if "OWE" in auth or "ENHANCED" in auth:
            return "OWE"
        if "OPEN" in auth or "ABIERT" in auth:
            return "Abierta"
        return "Desconocida"

    @property
    def es_segura(self) -> bool:
        return self.nivel_seguridad in ("WPA2", "WPA3", "OWE")

    @property
    def es_debil(self) -> bool:
        """Cifrado obsoleto: WEP y WPA (v1) se consideran inseguros."""
        return self.nivel_seguridad in ("WEP", "WPA")

    @property
    def mac_local(self) -> bool:
        """BSSID virtual/aleatorio (bit de administración local activo)."""
        return _es_mac_local(self.bssid)

    @property
    def frecuencia_mhz(self) -> Optional[int]:
        """Frecuencia central del canal, según la banda."""
        if self.canal is None:
            return None
        if self.banda == "2.4 GHz":
            return 2484 if self.canal == 14 else 2407 + 5 * self.canal
        if self.banda == "5 GHz":
            return 5000 + 5 * self.canal
        if self.banda == "6 GHz":
            return 5950 + 5 * self.canal
        return None

    @property
    def distancia_estimada_m(self) -> Optional[float]:
        """
        Distancia aproximada al AP con el modelo log-distancia.
        Es solo orientativa: paredes, antenas y la propia conversión señal→dBm de Windows
        introducen errores grandes. Úsela para comparar APs entre sí, no como medición.
        """
        f = self.frecuencia_mhz
        if not f:
            return None
        perdida_1m = 20 * math.log10(f) - 27.55   # pérdida en espacio libre a 1 m
        exponente = (POTENCIA_TX_DBM - self.dbm - perdida_1m) / (10 * EXPONENTE_PERDIDA)
        return round(max(10 ** exponente, 1.0), 1)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["calidad"] = self.calidad
        d["dbm"] = self.dbm
        d["nivel_seguridad"] = self.nivel_seguridad
        d["es_segura"] = self.es_segura
        d["frecuencia_mhz"] = self.frecuencia_mhz
        d["distancia_est_m"] = self.distancia_estimada_m
        d["mac_local"] = self.mac_local
        return d

    @classmethod
    def desde_dict(cls, datos: dict) -> "RedWiFi":
        """Reconstruye una red desde el historial, ignorando campos calculados o desconocidos."""
        nombres = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in datos.items() if k in nombres})


# ──────────────────────────────────────────────
# Escáner principal
# ──────────────────────────────────────────────
class PlataformaNoSoportada(RuntimeError):
    pass


# Las claves de netsh están localizadas; se aceptan inglés y español (y tolera tildes mal decodificadas).
_RE_SSID = re.compile(r"^ssid\s*\d+$")
_RE_BSSID = re.compile(r"^bssid\s*\d+$")
_PATRONES_CAMPO = {
    "señal": re.compile(r"^(signal|se.{0,2}al)$"),
    "canal": re.compile(r"^(channel|canal)$"),
    "seguridad": re.compile(r"^(authentication|autenticaci.{0,3}n)$"),
    "cifrado": re.compile(r"^(encryption|cifrado)$"),
    "tipo_radio": re.compile(r"^(radio type|tipo de radio)$"),
    "banda": re.compile(r"^(band|banda)$"),
}


def _campo(clave: str) -> Optional[str]:
    for nombre, patron in _PATRONES_CAMPO.items():
        if patron.match(clave):
            return nombre
    return None


# Claves de `netsh wlan show interfaces` (inglés y español).
_PATRONES_INTERFAZ = {
    "interfaz": re.compile(r"^(name|nombre)$"),
    "estado": re.compile(r"^(state|estado)$"),
    "ssid": re.compile(r"^ssid$"),
    "bssid": re.compile(r"^(ap )?bssid$"),
    "señal": re.compile(r"^(signal|se.{0,2}al)$"),
    "canal": re.compile(r"^(channel|canal)$"),
    "banda": re.compile(r"^(band|banda)$"),
    "tipo_radio": re.compile(r"^(radio type|tipo de radio)$"),
    "seguridad": re.compile(r"^(authentication|autenticaci.{0,3}n)$"),
    "cifrado": re.compile(r"^(cipher|cifrado|encryption)$"),
    "rx_mbps": re.compile(r"^(receive rate.*|velocidad de recepci.{0,3}n.*)$"),
    "tx_mbps": re.compile(r"^(transmit rate.*|velocidad de transmisi.{0,3}n.*)$"),
    "perfil": re.compile(r"^(profile|perfil)$"),
}

# Claves de `netsh wlan show profiles` / `show profile name=...`
_RE_PERFIL_LISTADO = re.compile(
    r"^(all user profile|(current )?user profile|perfil de todos los usuarios|perfil de usuario( actual)?)$"
)
_PATRONES_PERFIL = {
    "seguridad": re.compile(r"^(authentication|autenticaci.{0,3}n)$"),
    "cifrado": re.compile(r"^(cipher|cifrado|encryption)$"),
    "modo": re.compile(r"^(connection mode|modo de conexi.{0,3}n)$"),
}


def _a_float(texto: str) -> Optional[float]:
    m = re.search(r"\d+(?:[.,]\d+)?", texto)
    return float(m.group(0).replace(",", ".")) if m else None


@dataclass
class InfoConexion:
    """Estado de la conexión Wi-Fi activa (`netsh wlan show interfaces`)."""

    interfaz: str = ""
    estado: str = ""
    ssid: str = ""
    bssid: str = ""
    señal: int = 0
    canal: Optional[int] = None
    banda: str = ""
    tipo_radio: str = ""
    seguridad: str = ""
    cifrado: str = ""
    rx_mbps: Optional[float] = None
    tx_mbps: Optional[float] = None
    perfil: str = ""

    @property
    def conectado(self) -> bool:
        return _normalizar(self.estado) in ("connected", "conectado")

    @property
    def red(self) -> RedWiFi:
        """La conexión como RedWiFi, para reutilizar calidad, dBm y nivel de seguridad."""
        return RedWiFi(
            ssid=self.ssid or SSID_OCULTO,
            bssid=(self.bssid or "N/A").lower(),
            señal=self.señal,
            canal=self.canal,
            seguridad=self.seguridad or "N/A",
            cifrado=self.cifrado or "N/A",
            tipo_radio=self.tipo_radio or "N/A",
            banda=self.banda,
        )


@dataclass
class PerfilGuardado:
    """Perfil Wi-Fi guardado en Windows. Solo metadatos: nunca se lee la contraseña."""

    nombre: str
    seguridad: str = "N/A"
    cifrado: str = "N/A"
    auto_conectar: bool = False

    @property
    def nivel_seguridad(self) -> str:
        return RedWiFi(ssid=self.nombre, seguridad=self.seguridad, cifrado=self.cifrado).nivel_seguridad

    @property
    def es_riesgoso(self) -> bool:
        return self.nivel_seguridad in ("Abierta", "WEP", "WPA")


class WiFiScanner:
    """Escanea con `netsh wlan` (Windows)."""

    def __init__(self):
        if sys.platform != "win32":
            raise PlataformaNoSoportada("Este escáner requiere Windows (usa netsh).")
        self._codec = _codepage_oem()

    def _netsh(self, *args: str) -> Optional[str]:
        cmd = ["netsh", "wlan", *args]
        try:
            r = subprocess.run(
                cmd,
                capture_output=True,
                timeout=NETSH_TIMEOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except FileNotFoundError:
            logger.error("'netsh' no encontrado. ¿Está ejecutando esto en Windows?")
            return None
        except subprocess.TimeoutExpired:
            logger.error("netsh no respondió en %ss.", NETSH_TIMEOUT)
            return None
        except OSError as e:
            logger.error("Error de sistema al ejecutar netsh: %s", e)
            return None

        salida = r.stdout.decode(self._codec, errors="replace")
        if r.returncode != 0:
            detalle = _primera_linea(salida) or _primera_linea(r.stderr.decode(self._codec, errors="replace"))
            logger.error("netsh retornó error (código %s): %s", r.returncode, detalle)
            return None
        return salida

    def escanear(self) -> list[RedWiFi]:
        """Devuelve los puntos de acceso visibles, ordenados por señal."""
        salida = self._netsh("show", "networks", "mode=bssid")
        if salida is None:
            return []
        redes = self._parsear(salida)
        if not redes:
            logger.warning("No se detectaron redes. Salida de netsh: %s", _primera_linea(salida) or "(vacía)")
            logger.warning(
                "Verifique que el Wi-Fi esté activado y que el servicio WLAN esté corriendo. "
                "En Windows 11 el escaneo puede requerir tener habilitados los Servicios de ubicación."
            )
        return redes

    def info_conexion(self) -> Optional[InfoConexion]:
        """Datos de la conexión Wi-Fi activa (None si no hay ninguna)."""
        salida = self._netsh("show", "interfaces")
        if not salida:
            return None
        return next((i for i in self._parsear_interfaces(salida) if i.conectado), None)

    def bssid_conectado(self) -> Optional[str]:
        """BSSID del punto de acceso al que está conectado el equipo (None si no hay conexión)."""
        info = self.info_conexion()
        return (info.bssid.lower() or None) if info else None

    @staticmethod
    def _parsear_interfaces(texto: str) -> list[InfoConexion]:
        """Un bloque por interfaz; cada bloque arranca con la clave «Nombre» / «Name»."""
        interfaces: list[InfoConexion] = []
        actual: Optional[InfoConexion] = None
        for linea in texto.splitlines():
            if ":" not in linea:
                continue
            clave, valor = linea.split(":", 1)
            clave, valor = _normalizar(clave), valor.strip()
            campo = next((n for n, p in _PATRONES_INTERFAZ.items() if p.match(clave)), None)
            if campo is None:
                continue
            if campo == "interfaz":
                actual = InfoConexion(interfaz=valor)
                interfaces.append(actual)
                continue
            if actual is None:
                actual = InfoConexion()
                interfaces.append(actual)
            if campo in ("señal", "canal"):
                setattr(actual, campo, _a_int(valor) if campo == "canal" else (_a_int(valor) or 0))
            elif campo in ("rx_mbps", "tx_mbps"):
                setattr(actual, campo, _a_float(valor))
            elif campo == "bssid":
                actual.bssid = valor.lower()
            else:
                setattr(actual, campo, _limpiar(valor))
        return interfaces

    def perfiles_guardados(self) -> list[PerfilGuardado]:
        """
        Perfiles Wi-Fi guardados en el equipo, con su tipo de seguridad y modo de conexión.
        Nunca se pide `key=clear`: no se leen ni se muestran contraseñas.
        """
        salida = self._netsh("show", "profiles")
        if not salida:
            return []
        nombres: list[str] = []
        for linea in salida.splitlines():
            if ":" not in linea:
                continue
            clave, valor = linea.split(":", 1)
            if _RE_PERFIL_LISTADO.match(_normalizar(clave)) and valor.strip():
                nombres.append(valor.strip())

        perfiles = []
        for nombre in nombres:
            detalle = self._netsh("show", "profile", f"name={nombre}")
            perfiles.append(self._parsear_perfil(nombre, detalle or ""))
        return perfiles

    @staticmethod
    def _parsear_perfil(nombre: str, texto: str) -> PerfilGuardado:
        perfil = PerfilGuardado(nombre)
        vistos: set[str] = set()
        for linea in texto.splitlines():
            if ":" not in linea:
                continue
            clave, valor = linea.split(":", 1)
            clave, valor = _normalizar(clave), valor.strip()
            for campo, patron in _PATRONES_PERFIL.items():
                if campo in vistos or not patron.match(clave):
                    continue
                vistos.add(campo)  # se toma la primera aparición de cada clave
                if campo == "modo":
                    perfil.auto_conectar = "automat" in _normalizar(valor)
                else:
                    setattr(perfil, campo, valor)
        return perfil

    @staticmethod
    def _parsear(texto: str) -> list[RedWiFi]:
        """
        Estructura de `netsh wlan show networks mode=bssid`:
            SSID n : nombre          ← autenticación y cifrado van a nivel SSID
            BSSID m : mac            ← señal, canal, banda y radio van por cada BSSID
        Genera una RedWiFi por cada BSSID (antes se perdían todos menos el último de cada SSID).
        """
        redes: list[RedWiFi] = []
        ssid, auth, cifrado = SSID_OCULTO, "N/A", "N/A"
        ap: Optional[dict] = None

        for linea in texto.split("\n"):
            if ":" not in linea:
                continue
            clave, valor = linea.split(":", 1)
            clave, valor = _normalizar(clave), valor.strip()

            if _RE_SSID.match(clave):
                if ap:
                    redes.append(RedWiFi(**ap))
                    ap = None
                ssid = _limpiar(valor) or SSID_OCULTO
                auth = cifrado = "N/A"
            elif _RE_BSSID.match(clave):
                if ap:
                    redes.append(RedWiFi(**ap))
                ap = {"ssid": ssid, "bssid": valor.lower(), "seguridad": auth, "cifrado": cifrado}
            else:
                campo = _campo(clave)
                if campo is None:
                    continue
                if ap is None:
                    if campo == "seguridad":
                        auth = valor
                    elif campo == "cifrado":
                        cifrado = valor
                elif campo == "señal":
                    ap[campo] = _a_int(valor) or 0
                elif campo == "canal":
                    ap[campo] = _a_int(valor)
                else:
                    ap[campo] = valor

        if ap:
            redes.append(RedWiFi(**ap))

        # Con dos adaptadores Wi-Fi netsh repite cada AP: queda la lectura más fuerte.
        unicas: dict[str, RedWiFi] = {}
        for r in sorted(redes, key=lambda r: r.señal, reverse=True):
            unicas.setdefault(r.bssid, r)
        return list(unicas.values())


# ──────────────────────────────────────────────
# Filtros y orden
# ──────────────────────────────────────────────
@dataclass
class Filtros:
    ssid: Optional[str] = None
    solo_seguras: bool = False
    banda: Optional[str] = None      # "2.4 GHz" / "5 GHz" / "6 GHz"
    min_senal: int = 0
    ordenar: str = "senal"           # senal | ssid | canal

    def aplicar(self, redes: list[RedWiFi]) -> list[RedWiFi]:
        res = redes
        if self.ssid:
            txt = self.ssid.lower()
            res = [r for r in res if txt in r.ssid.lower()]
        if self.solo_seguras:
            res = [r for r in res if r.es_segura]
        if self.banda:
            res = [r for r in res if r.banda == self.banda]
        if self.min_senal:
            res = [r for r in res if r.señal >= self.min_senal]

        claves = {
            "senal": lambda r: -r.señal,
            "ssid": lambda r: (r.ssid.lower(), -r.señal),
            "canal": lambda r: (r.canal if r.canal is not None else 9999, -r.señal),
        }
        return sorted(res, key=claves[self.ordenar])


# ──────────────────────────────────────────────
# Historial persistente (JSON Lines: append-only, sin reescribir todo en cada escaneo)
# ──────────────────────────────────────────────
class Historial:
    def __init__(self, path: Path | str = HISTORIAL_FILE, maximo: int = MAX_ESCANEOS_HISTORIAL):
        self.path = Path(path)
        self.maximo = maximo
        self._n: Optional[int] = None

    def _contar(self) -> int:
        if not self.path.exists():
            return 0
        with self.path.open("r", encoding="utf-8", errors="ignore") as f:
            return sum(1 for _ in f)

    def guardar_escaneo(self, redes: list[RedWiFi]):
        entrada = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "redes": [r.to_dict() for r in redes],
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self._n is None:
                self._n = self._contar()
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entrada, ensure_ascii=False) + "\n")
            self._n += 1
            if self._n > self.maximo + max(10, self.maximo // 10):
                self._recortar()
            logger.debug("Historial guardado en '%s' (%s escaneos).", self.path, self._n)
        except OSError as e:
            logger.error("No se pudo guardar el historial: %s", e)

    def _recortar(self):
        with self.path.open("r", encoding="utf-8", errors="ignore") as f:
            ultimas = deque(f, maxlen=self.maximo)
        _escribir_atomico(self.path, "".join(ultimas))
        self._n = len(ultimas)

    def leer_escaneos(self) -> list[dict]:
        """Escaneos guardados, del más antiguo al más reciente. Las líneas corruptas se ignoran."""
        entradas: list[dict] = []
        if not self.path.exists():
            return entradas
        with self.path.open("r", encoding="utf-8", errors="ignore") as f:
            for linea in f:
                try:
                    e = json.loads(linea)
                except json.JSONDecodeError:
                    continue
                if isinstance(e, dict) and "timestamp" in e and isinstance(e.get("redes"), list):
                    entradas.append(e)
        return entradas

    @staticmethod
    def redes_de(entrada: dict) -> list[RedWiFi]:
        """Redes de un escaneo del historial (tolera registros de versiones anteriores)."""
        redes = []
        for d in entrada.get("redes", []):
            try:
                redes.append(RedWiFi.desde_dict(d))
            except (TypeError, ValueError):
                continue
        return redes

    def listar_escaneos(self, ultimos: int = 20):
        entradas = [(e["timestamp"], len(e["redes"])) for e in self.leer_escaneos()]

        total = len(entradas)
        print(f"\n📂 Historial: {total} escaneos  ({self.path})")
        if not total:
            return
        inicio = max(0, total - ultimos)
        if inicio:
            print(f"  … mostrando los últimos {ultimos}")
        for i, (ts, n) in enumerate(entradas[inicio:], inicio + 1):
            print(f"  {i:>4}. {ts}  —  {n} redes")


# ──────────────────────────────────────────────
# Exportación
# ──────────────────────────────────────────────
class Exportador:

    @staticmethod
    def a_json(redes: list[RedWiFi], archivo: str = "redes.json") -> bool:
        if not redes:
            logger.warning("No hay redes para exportar a JSON.")
            return False
        try:
            _escribir_atomico(archivo, json.dumps([r.to_dict() for r in redes], indent=2, ensure_ascii=False))
        except OSError as e:
            logger.error("No se pudo exportar a '%s': %s", archivo, e)
            return False
        logger.info("Exportado JSON → %s", archivo)
        return True

    @staticmethod
    def a_csv(redes: list[RedWiFi], archivo: str = "redes.csv", sep: str = ",") -> bool:
        """CSV con BOM UTF-8 para que Excel muestre bien las tildes y la ñ."""
        if not redes:
            logger.warning("No hay redes para exportar a CSV.")
            return False
        # Los SSID los elige quien emite la red: se neutralizan las fórmulas de Excel/Calc.
        filas = [
            {
                k: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v
                for k, v in r.to_dict().items()
            }
            for r in redes
        ]
        buf = io.StringIO(newline="")
        writer = csv.DictWriter(buf, fieldnames=list(filas[0]), delimiter=sep)
        writer.writeheader()
        writer.writerows(filas)
        try:
            _escribir_atomico(archivo, buf.getvalue(), encoding="utf-8-sig", newline="")
        except PermissionError:
            logger.error("No se pudo escribir '%s'. ¿Está abierto en Excel?", archivo)
            return False
        except OSError as e:
            logger.error("No se pudo exportar a '%s': %s", archivo, e)
            return False
        logger.info("Exportado CSV  → %s", archivo)
        return True

    @staticmethod
    def a_html(
        redes: list[RedWiFi],
        archivo: str = "reporte.html",
        hallazgos: Optional[list["Hallazgo"]] = None,
        conexion: Optional[InfoConexion] = None,
        todas: Optional[list[RedWiFi]] = None,
    ) -> bool:
        """
        Reporte HTML de un solo archivo (sin recursos externos). Los SSID los controla quien
        transmite la red, así que TODO texto dinámico se escapa y la página lleva una CSP estricta.
        """
        if not redes:
            logger.warning("No hay redes para exportar a HTML.")
            return False
        esc = html.escape
        clase_cal = {"Excelente": "q-exc", "Buena": "q-bue", "Regular": "q-reg", "Débil": "q-deb"}

        filas = []
        for i, r in enumerate(redes, 1):
            if r.es_segura:
                sec = "ok"
            elif r.nivel_seguridad == "Abierta":
                sec = "abierta"
            elif r.es_debil:
                sec = "debil"
            else:
                sec = "desc"
            ancho = min(max(r.señal, 0), 100)
            dist = r.distancia_estimada_m
            conectada = bool(conexion and conexion.conectado and conexion.bssid.lower() == r.bssid)
            filas.append(
                "<tr>"
                f"<td>{i}{' ★' if conectada else ''}</td>"
                f"<td>{esc(r.ssid)}</td>"
                f"<td class='mono'>{esc(r.bssid)}</td>"
                f"<td>{esc(r.fabricante) if r.fabricante else '–'}</td>"
                f"<td><div class='bar'><span class='{clase_cal[r.calidad]}' style='width:{ancho}%'></span></div>"
                f"{r.señal}% · {r.dbm} dBm</td>"
                f"<td>{'–' if r.canal is None else r.canal}</td>"
                f"<td>{esc(r.banda)}</td>"
                f"<td>{'–' if dist is None else f'~{dist:.0f} m'}</td>"
                f"<td><span class='tag {sec}'>{esc(r.nivel_seguridad)}</span></td>"
                "</tr>"
            )

        graficos = []
        for banda, canales in sorted(AnalizadorCanales.analizar(todas or redes).items()):
            maximo = max(len(aps) for aps in canales.values())
            barras = "".join(
                f"<div class='fila'><span class='lbl'>Canal {canal}</span>"
                f"<div class='bar'><span class='q-bue' style='width:{len(aps) * 100 // maximo}%'></span></div>"
                f"<span>{len(aps)} AP</span></div>"
                for canal, aps in sorted(canales.items())
            )
            recom = AnalizadorCanales.recomendar_canal(todas or redes, banda)
            extra = f"<p>💡 Canal recomendado: <b>{recom}</b></p>" if recom is not None else ""
            graficos.append(f"<h3>{esc(banda)}</h3>{barras}{extra}")

        bloque_hallazgos = ""
        if hallazgos is not None:
            if hallazgos:
                items = []
                for h in hallazgos:
                    detalle_redes = "".join(
                        f"<li class='mono'>{esc(r.ssid)} · {esc(r.bssid)} · canal "
                        f"{'–' if r.canal is None else r.canal} · {esc(r.nivel_seguridad)} · {r.señal}%</li>"
                        for r in h.redes[:10]
                    )
                    items.append(
                        f"<div class='hallazgo {esc(h.severidad)}'><b>[{esc(h.severidad.upper())}] "
                        f"{esc(h.titulo)}</b><p>{esc(h.detalle)}</p><ul>{detalle_redes}</ul></div>"
                    )
                bloque_hallazgos = "<h2>🛡️ Auditoría de seguridad</h2>" + "".join(items)
            else:
                bloque_hallazgos = "<h2>🛡️ Auditoría de seguridad</h2><p>✅ Sin hallazgos.</p>"

        seguras = sum(1 for r in redes if r.es_segura)
        debiles = sum(1 for r in redes if r.es_debil)
        abiertas = sum(1 for r in redes if r.nivel_seguridad == "Abierta")
        tarjetas = "".join(
            f"<div class='card'><b>{valor}</b><span>{esc(texto)}</span></div>"
            for valor, texto in (
                (len(redes), "Puntos de acceso"),
                (len({r.ssid for r in redes}), "SSID únicos"),
                (seguras, "Seguras"),
                (debiles, "Débiles (WEP/WPA)"),
                (abiertas, "Abiertas"),
            )
        )
        ahora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        documento = (
            "<!DOCTYPE html><html lang='es'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>Reporte Wi-Fi — {ahora}</title><style>{_CSS_REPORTE}</style></head><body>"
            f"<h1>📡 Reporte Wi-Fi</h1><p class='sub'>Generado el {ahora} · wifi_scanner {__version__}</p>"
            f"<div class='cards'>{tarjetas}</div>"
            f"{bloque_hallazgos}"
            "<h2>Redes detectadas</h2><div class='scroll'><table><thead><tr>"
            "<th>#</th><th>SSID</th><th>BSSID</th><th>Fabricante</th><th>Señal</th><th>Canal</th>"
            "<th>Banda</th><th>Dist. est.</th><th>Seguridad</th></tr></thead><tbody>"
            f"{''.join(filas)}</tbody></table></div>"
            f"<h2>📊 Canales</h2>{''.join(graficos)}"
            "<p class='sub'>La distancia es una estimación orientativa. ★ = red a la que está conectado.</p>"
            "</body></html>"
        )
        try:
            _escribir_atomico(archivo, documento)
        except OSError as e:
            logger.error("No se pudo exportar a '%s': %s", archivo, e)
            return False
        logger.info("Exportado HTML → %s", archivo)
        return True


# ──────────────────────────────────────────────
# Análisis de canales
# ──────────────────────────────────────────────
class AnalizadorCanales:
    """
    Agrupa por banda (el canal 1 de 2.4 GHz no es el canal 1 de 6 GHz) y recomienda
    el canal con menos interferencia ponderada por intensidad de señal.
    Nota: si analiza su propio router, su red también cuenta como ocupación.
    """

    CANDIDATOS = {
        "2.4 GHz": (1, 6, 11),
        "5 GHz": (36, 40, 44, 48, 149, 153, 157, 161),  # sin canales DFS
    }

    @staticmethod
    def analizar(redes: list[RedWiFi]) -> dict[str, dict[int, list[RedWiFi]]]:
        por_banda: dict[str, dict[int, list[RedWiFi]]] = defaultdict(lambda: defaultdict(list))
        for r in redes:
            if r.canal is not None:
                por_banda[r.banda][r.canal].append(r)
        return {b: dict(c) for b, c in por_banda.items()}

    @staticmethod
    def _interferencia(redes: list[RedWiFi], banda: str, canal: int) -> float:
        total = 0.0
        for r in redes:
            if r.banda != banda or r.canal is None:
                continue
            if banda == "2.4 GHz":
                # Canales de 20 MHz separados por menos de 5 se solapan parcialmente.
                sep = abs(r.canal - canal)
                if sep < 5:
                    total += r.señal * (1 - sep / 5)
            elif r.canal == canal:
                total += r.señal
        return total

    @staticmethod
    def recomendar_canal(redes: list[RedWiFi], banda: str = "2.4 GHz") -> Optional[int]:
        candidatos = AnalizadorCanales.CANDIDATOS.get(banda)
        if not candidatos:
            return None
        return min(candidatos, key=lambda c: AnalizadorCanales._interferencia(redes, banda, c))

    @staticmethod
    def mostrar_mapa(redes: list[RedWiFi]):
        uso = AnalizadorCanales.analizar(redes)
        if not uso:
            print("\n📊 Mapa de canales: sin datos.")
            return
        print("\n📊 Mapa de canales:")
        for banda in sorted(uso):
            print(f"\n  {COLORES['bold']}{banda}{COLORES['reset']}")
            for canal in sorted(uso[banda]):
                aps = uso[banda][canal]
                ssids = ", ".join(sorted({r.ssid for r in aps}))
                barra = "█" * min(len(aps), 12)
                print(f"    Canal {canal:>3} {barra:<12} {len(aps):>2} AP  {_recortar(ssids, 60)}")
            recom = AnalizadorCanales.recomendar_canal(redes, banda)
            if recom is not None:
                print(f"    💡 Canal recomendado: {recom}")


# ──────────────────────────────────────────────
# Fabricante por MAC (base OUI de la IEEE)
# ──────────────────────────────────────────────
class BaseOui:
    """
    Resuelve el fabricante a partir de los 3 primeros bytes del BSSID con el listado público
    de la IEEE (MA-L). Se descarga una sola vez con --actualizar-oui y queda en caché local.
    """

    def __init__(self, path: Path | str = OUI_FILE):
        self.path = Path(path)
        self._tabla: Optional[dict[str, str]] = None

    @property
    def disponible(self) -> bool:
        return self.path.is_file()

    def _cargar(self) -> dict[str, str]:
        tabla: dict[str, str] = {}
        if not self.path.is_file():
            return tabla
        try:
            with self.path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
                for fila in csv.reader(f):
                    # Columnas IEEE: Registry, Assignment, Organization Name, Organization Address
                    if len(fila) >= 3 and re.fullmatch(r"[0-9A-Fa-f]{6}", fila[1].strip()):
                        tabla[fila[1].strip().upper()] = fila[2].strip()
        except (OSError, csv.Error) as e:
            logger.error("No se pudo leer la base OUI '%s': %s", self.path, e)
        return tabla

    def buscar(self, mac: str) -> str:
        if self._tabla is None:
            self._tabla = self._cargar()
        if _es_mac_local(mac):
            return ""  # MAC virtual/aleatoria: el prefijo no identifica al fabricante
        return self._tabla.get(re.sub(r"[^0-9A-Fa-f]", "", mac).upper()[:6], "")

    def aplicar(self, redes: list[RedWiFi]):
        for r in redes:
            r.fabricante = self.buscar(r.bssid)

    def actualizar(self, url: str = OUI_URL, timeout: int = 30) -> bool:
        """Descarga el listado oficial de la IEEE y lo guarda en caché."""
        req = urllib.request.Request(url, headers={"User-Agent": f"wifi-scanner/{__version__}"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                datos = resp.read(MAX_OUI_BYTES + 1)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as e:
            logger.error("No se pudo descargar la base OUI: %s", e)
            return False
        if len(datos) > MAX_OUI_BYTES:
            logger.error("La base OUI descargada es más grande de lo esperado; se descarta.")
            return False
        texto = datos.decode("utf-8-sig", errors="replace")
        if "assignment" not in texto[:300].lower():
            logger.error("El archivo descargado no tiene el formato esperado de la IEEE.")
            return False
        try:
            _escribir_atomico(self.path, texto, newline="")
        except OSError as e:
            logger.error("No se pudo guardar la base OUI en '%s': %s", self.path, e)
            return False
        self._tabla = self._cargar()
        logger.info("Base OUI actualizada → %s (%s fabricantes)", self.path, len(self._tabla))
        return True


# ──────────────────────────────────────────────
# Auditoría de seguridad
# ──────────────────────────────────────────────
_ORDEN_SEVERIDAD = {"alta": 0, "media": 1, "baja": 2, "info": 3}


@dataclass
class Hallazgo:
    severidad: str          # alta | media | baja | info
    titulo: str
    detalle: str
    redes: list[RedWiFi] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "severidad": self.severidad,
            "titulo": self.titulo,
            "detalle": self.detalle,
            "redes": [
                {"ssid": r.ssid, "bssid": r.bssid, "canal": r.canal, "seguridad": r.nivel_seguridad}
                for r in self.redes
            ],
        }


class LineaBase:
    """
    Lista de APs confiables por SSID ({ssid: [bssid, …]}). Permite detectar un punto de acceso
    que anuncia el nombre de SU red pero no es suyo (AP intruso / evil twin).
    """

    @staticmethod
    def guardar(redes: list[RedWiFi], archivo: Path | str) -> bool:
        por_ssid: dict[str, set[str]] = defaultdict(set)
        for r in redes:
            if r.ssid != SSID_OCULTO:
                por_ssid[r.ssid].add(r.bssid.lower())
        if not por_ssid:
            logger.warning("No hay redes con nombre para guardar como línea base.")
            return False
        contenido = {
            "version": 1,
            "creado": datetime.now().isoformat(timespec="seconds"),
            "redes": {ssid: sorted(b) for ssid, b in sorted(por_ssid.items())},
        }
        try:
            _escribir_atomico(archivo, json.dumps(contenido, indent=2, ensure_ascii=False))
        except OSError as e:
            logger.error("No se pudo guardar la línea base en '%s': %s", archivo, e)
            return False
        logger.info(
            "Línea base guardada → %s (%s SSID, %s APs)",
            archivo, len(por_ssid), sum(len(b) for b in por_ssid.values()),
        )
        return True

    @staticmethod
    def cargar(archivo: Path | str) -> Optional[dict[str, set[str]]]:
        try:
            datos = json.loads(Path(archivo).read_text(encoding="utf-8"))
            return {ssid: {b.lower() for b in bssids} for ssid, bssids in datos["redes"].items()}
        except (OSError, ValueError, KeyError, AttributeError, TypeError) as e:
            logger.error("No se pudo leer la línea base '%s': %s", archivo, e)
            return None


class Auditor:
    """
    Revisión pasiva de lo que ya ve Windows: no envía paquetes ni intenta conectarse.
    Los hallazgos son indicios para revisar, no pruebas de un ataque.
    """

    UMBRAL_CONGESTION = 5  # APs en un mismo canal

    @staticmethod
    def auditar(
        redes: list[RedWiFi],
        linea_base: Optional[dict[str, set[str]]] = None,
        conexion: Optional[InfoConexion] = None,
    ) -> list[Hallazgo]:
        h: list[Hallazgo] = []

        if conexion and conexion.conectado:
            propia = conexion.red
            if propia.nivel_seguridad in ("Abierta", "WEP", "WPA"):
                h.append(Hallazgo(
                    "alta",
                    f"Está conectado a una red poco segura ({propia.nivel_seguridad})",
                    f"'{propia.ssid}' no ofrece un cifrado moderno: el tráfico podría ser interceptado. "
                    "Evite datos sensibles o use una VPN.",
                    [propia],
                ))

        def con_nivel(*niveles: str) -> list[RedWiFi]:
            return [r for r in redes if r.nivel_seguridad in niveles]

        if (wep := con_nivel("WEP")):
            h.append(Hallazgo(
                "alta", f"{len(wep)} AP con cifrado WEP",
                "WEP se rompe en minutos. Si la red es suya, migre a WPA2/WPA3.", wep,
            ))
        if (wpa := con_nivel("WPA")):
            h.append(Hallazgo(
                "media", f"{len(wpa)} AP con WPA (v1/TKIP)",
                "WPA v1 está obsoleto. Si la red es suya, use WPA2-AES o WPA3.", wpa,
            ))
        if (abiertas := con_nivel("Abierta")):
            h.append(Hallazgo(
                "media", f"{len(abiertas)} AP sin cifrado (redes abiertas)",
                "Cualquiera cercano puede leer el tráfico no cifrado. Si es su red, active WPA2/WPA3.",
                abiertas,
            ))

        por_ssid: dict[str, list[RedWiFi]] = defaultdict(list)
        for r in redes:
            if r.ssid != SSID_OCULTO:
                por_ssid[r.ssid].append(r)

        for ssid, aps in sorted(por_ssid.items()):
            niveles = {r.nivel_seguridad for r in aps}
            if len(niveles) < 2:
                continue
            degradado = bool(niveles & {"Abierta", "WEP", "WPA"})
            mezcla = ", ".join(sorted(niveles))
            if degradado:
                h.append(Hallazgo(
                    "alta", f"Posible gemelo malicioso: '{ssid}' con seguridad mixta",
                    f"El mismo nombre aparece con {mezcla}. Puede ser un AP falso (evil twin) que "
                    "imita a uno legítimo; verifique los BSSID.",
                    aps,
                ))
            else:
                h.append(Hallazgo(
                    "baja", f"'{ssid}' anunciado con seguridad mixta",
                    f"El mismo nombre aparece con {mezcla}; es habitual en modo de transición WPA2/WPA3.",
                    aps,
                ))

        for ssid, conocidos in sorted((linea_base or {}).items()):
            ajenos = [r for r in por_ssid.get(ssid, []) if r.bssid.lower() not in conocidos]
            if ajenos:
                h.append(Hallazgo(
                    "alta", f"AP no reconocido anunciando '{ssid}'",
                    "Su BSSID no figura en la línea base. Puede ser un AP intruso o un repetidor/equipo "
                    "nuevo legítimo; confírmelo antes de conectarse.",
                    ajenos,
                ))

        if (ocultas := [r for r in redes if r.ssid == SSID_OCULTO]):
            h.append(Hallazgo(
                "info", f"{len(ocultas)} AP con SSID oculto",
                "Ocultar el nombre no aporta seguridad real; solo dificulta la conexión de los equipos.",
                ocultas,
            ))

        for banda, canales in sorted(AnalizadorCanales.analizar(redes).items()):
            for canal, aps in sorted(canales.items()):
                if len(aps) >= Auditor.UMBRAL_CONGESTION:
                    h.append(Hallazgo(
                        "baja", f"Canal {canal} saturado ({banda})",
                        f"{len(aps)} puntos de acceso comparten el canal. Pruebe --canales para ver uno libre.",
                        aps,
                    ))

        h.sort(key=lambda x: _ORDEN_SEVERIDAD[x.severidad])
        return h

    @staticmethod
    def codigo_salida(hallazgos: list[Hallazgo]) -> int:
        """2 si hay hallazgos de severidad alta (útil para scripts y CI)."""
        return 2 if any(x.severidad == "alta" for x in hallazgos) else 0

    @staticmethod
    def mostrar(hallazgos: list[Hallazgo]):
        C = COLORES
        print(f"\n🛡️  {C['bold']}Auditoría de seguridad{C['reset']}")
        if not hallazgos:
            print(f"  {C['verde']}✅ Sin hallazgos.{C['reset']}")
            return
        estilos = {
            "alta": ("🔴", C["rojo"]),
            "media": ("🟠", C["amarillo"]),
            "baja": ("🟡", C["gris"]),
            "info": ("ℹ️ ", C["gris"]),
        }
        for h in hallazgos:
            icono, col = estilos[h.severidad]
            print(f"\n  {icono} {col}[{h.severidad.upper()}] {h.titulo}{C['reset']}")
            print(f"     {h.detalle}")
            for r in h.redes[:6]:
                canal = r.canal if r.canal is not None else "-"
                print(
                    f"     {C['gris']}· {_recortar(r.ssid, 26):<26} {r.bssid}  canal {canal:>3}  "
                    f"{r.nivel_seguridad:<10} {r.señal}%{C['reset']}"
                )
            if len(h.redes) > 6:
                print(f"     {C['gris']}… y {len(h.redes) - 6} más{C['reset']}")
        resumen = {s: sum(1 for x in hallazgos if x.severidad == s) for s in _ORDEN_SEVERIDAD}
        print(
            f"\n  Resumen: {resumen['alta']} alta(s) · {resumen['media']} media(s) · "
            f"{resumen['baja']} baja(s) · {resumen['info']} info"
        )


# ──────────────────────────────────────────────
# Cambios entre escaneos (monitor y comparación de historial)
# ──────────────────────────────────────────────
@dataclass
class Cambios:
    nuevas: list[RedWiFi] = field(default_factory=list)
    perdidas: list[RedWiFi] = field(default_factory=list)
    variaciones: list[tuple[RedWiFi, int]] = field(default_factory=list)      # (red actual, señal previa)
    modificadas: list[tuple[RedWiFi, RedWiFi]] = field(default_factory=list)  # (antes, ahora)

    @property
    def hay(self) -> bool:
        return bool(self.nuevas or self.perdidas or self.variaciones or self.modificadas)


def calcular_cambios(previo: dict[str, RedWiFi], actual: dict[str, RedWiFi], umbral: int = 10) -> Cambios:
    """Compara dos escaneos indexados por BSSID. `modificadas` = mismo BSSID con otro canal, SSID o seguridad."""
    c = Cambios()
    for bssid, ahora in actual.items():
        antes = previo.get(bssid)
        if antes is None:
            c.nuevas.append(ahora)
            continue
        if (antes.canal, antes.nivel_seguridad, antes.ssid) != (ahora.canal, ahora.nivel_seguridad, ahora.ssid):
            c.modificadas.append((antes, ahora))
        if abs(ahora.señal - antes.señal) >= umbral:
            c.variaciones.append((ahora, antes.señal))
    c.perdidas = [r for bssid, r in previo.items() if bssid not in actual]
    return c


def mostrar_cambios(c: Cambios, titulo: str = "Cambios desde el escaneo anterior", limite: int = 5):
    C = COLORES
    print(f"\n  {C['bold']}{titulo}:{C['reset']}")
    if not c.hay:
        print(f"  {C['gris']}Sin cambios relevantes.{C['reset']}")
        return

    def imprimir(items, formato, color):
        for it in items[:limite]:
            print(f"  {color}{formato(it)}{C['reset']}")
        if len(items) > limite:
            print(f"  {C['gris']}… y {len(items) - limite} más{C['reset']}")

    def canal(r: RedWiFi) -> str:
        return "-" if r.canal is None else str(r.canal)

    imprimir(c.nuevas, lambda r: f"+ {r.ssid} ({r.bssid}) — {r.señal}%", C["verde"])
    imprimir(c.perdidas, lambda r: f"- {r.ssid} ({r.bssid}) — última señal {r.señal}%", C["rojo"])
    imprimir(
        c.modificadas,
        lambda t: (
            f"≠ {t[1].ssid} ({t[1].bssid}): canal {canal(t[0])}→{canal(t[1])}, "
            f"seguridad {t[0].nivel_seguridad}→{t[1].nivel_seguridad}"
            + (f", nombre «{t[0].ssid}»→«{t[1].ssid}»" if t[0].ssid != t[1].ssid else "")
        ),
        C["rojo"],
    )
    imprimir(c.variaciones, lambda t: f"~ {t[0].ssid}: {t[1]}% → {t[0].señal}%", C["amarillo"])


class Comparador:
    @staticmethod
    def desde_historial(historial: Historial, a: Optional[int] = None, b: Optional[int] = None) -> int:
        """Compara dos escaneos del historial (números de --historial; por defecto, los dos últimos)."""
        escaneos = historial.leer_escaneos()
        if len(escaneos) < 2:
            print("\n⚖️  Se necesitan al menos 2 escaneos en el historial para comparar.")
            return 1
        if a is None or b is None:
            a, b = len(escaneos) - 1, len(escaneos)
        for n in (a, b):
            if not 1 <= n <= len(escaneos):
                logger.error("El escaneo #%s no existe (el historial tiene 1-%s).", n, len(escaneos))
                return 1
        previo = {r.bssid: r for r in Historial.redes_de(escaneos[a - 1])}
        actual = {r.bssid: r for r in Historial.redes_de(escaneos[b - 1])}
        print(f"\n⚖️  Comparando #{a} ({escaneos[a - 1]['timestamp']}) → #{b} ({escaneos[b - 1]['timestamp']})")
        mostrar_cambios(calcular_cambios(previo, actual), titulo="Diferencias", limite=25)
        return 0


# ──────────────────────────────────────────────
# Tendencia de señal (a partir del historial)
# ──────────────────────────────────────────────
class Tendencias:
    @staticmethod
    def calcular(escaneos: list[dict], texto: str, ultimos: int = 40) -> dict[str, dict]:
        """Serie de señal por BSSID (SSID o BSSID que contenga `texto`) en los últimos N escaneos."""
        escaneos = escaneos[-ultimos:]
        txt = texto.lower()
        series: dict[str, dict] = {}
        for i, escaneo in enumerate(escaneos):
            for r in Historial.redes_de(escaneo):
                if txt not in r.ssid.lower() and txt not in r.bssid.lower():
                    continue
                s = series.setdefault(r.bssid, {"valores": [None] * len(escaneos)})
                s["valores"][i] = r.señal
                s.update(ssid=r.ssid, canal=r.canal, banda=r.banda)  # dato más reciente
        for s in series.values():
            vistos = [v for v in s["valores"] if v is not None]
            s.update(
                vistos=len(vistos),
                total=len(escaneos),
                promedio=round(sum(vistos) / len(vistos)),
                minimo=min(vistos),
                maximo=max(vistos),
            )
        return series

    @staticmethod
    def mostrar(historial: Historial, texto: str, ultimos: int = 40) -> int:
        escaneos = historial.leer_escaneos()
        if not escaneos:
            print(f"\n📈 El historial está vacío ({historial.path}). Haga algunos escaneos primero.")
            return 1
        series = Tendencias.calcular(escaneos, texto, ultimos)
        if not series:
            print(f"\n📈 Ninguna red coincide con «{texto}» en los últimos {min(ultimos, len(escaneos))} escaneos.")
            return 1
        C = COLORES
        print(f"\n📈 {C['bold']}Tendencia de señal{C['reset']} — «{texto}»  (últimos {min(ultimos, len(escaneos))} escaneos)")
        for bssid, s in sorted(series.items(), key=lambda kv: -kv[1]["promedio"]):
            canal = "-" if s["canal"] is None else s["canal"]
            print(f"\n  {C['bold']}{_recortar(s['ssid'], 30)}{C['reset']}  {bssid}  canal {canal} · {s['banda']}")
            print(f"    {_sparkline(s['valores'], 60)}")
            print(
                f"    prom {s['promedio']}%  mín {s['minimo']}%  máx {s['maximo']}%  "
                f"visto {s['vistos']}/{s['total']} ({s['vistos'] * 100 // s['total']}%)"
            )
        return 0


_CSS_REPORTE = """
:root{--bg:#fff;--fg:#1a1a1a;--mut:#666;--bd:#ddd;--card:#f6f7f9;--ok:#1a7f37;--warn:#b26a00;--bad:#c62828}
@media (prefers-color-scheme:dark){:root{--bg:#14161a;--fg:#e8e8e8;--mut:#9aa0a6;--bd:#2c3036;--card:#1d2026;--ok:#56d364;--warn:#e3a008;--bad:#ff6b6b}}
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--fg);max-width:1100px;margin:0 auto;padding:1.5rem}
h1,h2,h3{margin:1.4rem 0 .6rem}.sub{color:var(--mut);font-size:.9rem}
.cards{display:flex;flex-wrap:wrap;gap:.75rem}.card{background:var(--card);border:1px solid var(--bd);border-radius:10px;padding:.8rem 1.1rem;min-width:130px}
.card b{display:block;font-size:1.6rem}.card span{color:var(--mut);font-size:.85rem}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:.9rem}
th,td{padding:.45rem .6rem;border-bottom:1px solid var(--bd);text-align:left;white-space:nowrap}th{color:var(--mut);font-weight:600}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:.82rem}
.bar{display:inline-block;width:90px;height:8px;background:var(--bd);border-radius:4px;margin-right:.5rem;vertical-align:middle;overflow:hidden}
.bar span{display:block;height:100%}.q-exc{background:var(--ok)}.q-bue{background:#2a7de1}.q-reg{background:var(--warn)}.q-deb{background:var(--bad)}
.tag{padding:.1rem .5rem;border-radius:999px;font-size:.78rem;border:1px solid currentColor}
.tag.ok{color:var(--ok)}.tag.abierta,.tag.debil{color:var(--bad)}.tag.desc{color:var(--mut)}
.fila{display:flex;align-items:center;gap:.6rem;margin:.25rem 0}.lbl{width:80px}
.hallazgo{border-left:4px solid var(--mut);background:var(--card);padding:.6rem 1rem;margin:.6rem 0;border-radius:0 8px 8px 0}
.hallazgo.alta{border-color:var(--bad)}.hallazgo.media{border-color:var(--warn)}.hallazgo p{margin:.3rem 0}
.hallazgo ul{margin:.3rem 0;padding-left:1.2rem;color:var(--mut)}
"""


# ──────────────────────────────────────────────
# Visualización
# ──────────────────────────────────────────────
def _color_calidad(calidad: str) -> str:
    return {
        "Excelente": COLORES["verde"],
        "Buena": COLORES["cyan"],
        "Regular": COLORES["amarillo"],
        "Débil": COLORES["rojo"],
    }[calidad]


class Visualizador:

    @staticmethod
    def mostrar_tabla(
        redes: list[RedWiFi],
        conectado: Optional[str] = None,
        mostrar_bssid: bool = False,
        mostrar_fabricante: bool = False,
        mostrar_distancia: bool = False,
    ):
        C = COLORES
        cab = f"{'#':>3}  {'SSID':<26} "
        if mostrar_bssid:
            cab += f"{'BSSID':<17} "
        if mostrar_fabricante:
            cab += f"{'Fabricante':<20} "
        cab += f"{'Señal':<15} {'Calidad':<9} {'Canal':>5} {'Banda':<7} "
        if mostrar_distancia:
            cab += f"{'Dist.':>7} "
        cab += "Seguridad"
        ancho = len(cab) + 5
        sep = "─" * ancho

        print(f"\n{C['bold']}{'📡 REDES WI-FI':^{ancho}}{C['reset']}")
        print(f"{C['gris']}{datetime.now().strftime('%Y-%m-%d %H:%M:%S'):^{ancho}}{C['reset']}")
        print(sep)
        print(cab)
        print(sep)

        hay_conectada = False
        for i, r in enumerate(redes, 1):
            col = _color_calidad(r.calidad)
            barra = "▓" * (r.señal // 10) + "░" * (10 - r.señal // 10)
            es_conectada = bool(conectado) and r.bssid == conectado
            hay_conectada |= es_conectada
            canal = r.canal if r.canal is not None else "-"
            icono = "🔒" if r.es_segura else ("🔓" if r.nivel_seguridad == "Abierta" else "⚠ ")

            fila = f"{i:>3}{'★' if es_conectada else ' '} {_recortar(r.ssid, 26):<26} "
            if mostrar_bssid:
                fila += f"{r.bssid:<17} "
            if mostrar_fabricante:
                fab = r.fabricante or ("(MAC local)" if r.mac_local else "-")
                fila += f"{_recortar(fab, 20):<20} "
            fila += (
                f"{col}{r.señal:>3}% {barra}{C['reset']} "
                f"{col}{r.calidad:<9}{C['reset']} "
                f"{canal:>5} {r.banda:<7} "
            )
            if mostrar_distancia:
                d = r.distancia_estimada_m
                fila += f"{('~' + format(d, '.0f') + ' m') if d is not None else '-':>7} "
            fila += f"{icono} {r.nivel_seguridad}"
            print(fila)

        print(sep)
        seguras = sum(1 for r in redes if r.es_segura)
        debiles = sum(1 for r in redes if r.es_debil)
        abiertas = sum(1 for r in redes if r.nivel_seguridad == "Abierta")
        print(
            f"  APs: {len(redes)}  |  SSIDs únicos: {len({r.ssid for r in redes})}  |  "
            f"Seguras: {seguras}  |  Débiles (WEP/WPA): {debiles}  |  Abiertas: {abiertas}"
        )
        if hay_conectada:
            print(f"  {C['gris']}★ = red a la que está conectado{C['reset']}")

        if redes:
            mejor = max(redes, key=lambda r: r.señal)
            print(
                f"\n  🏆 Mejor señal: {C['bold']}{mejor.ssid}{C['reset']} — {mejor.señal}% "
                f"({mejor.calidad}, {mejor.dbm} dBm) en canal {mejor.canal} [{mejor.banda}]"
            )

    @staticmethod
    def mostrar_conexion(info: Optional[InfoConexion]):
        C = COLORES
        print(f"\n🔗 {C['bold']}Conexión actual{C['reset']}")
        if info is None or not info.conectado:
            print("  Sin conexión Wi-Fi activa.")
            return
        r = info.red
        col = _color_calidad(r.calidad)
        col_seg = C["verde"] if r.es_segura else C["rojo"]
        rx = "-" if info.rx_mbps is None else f"{info.rx_mbps:g}"
        tx = "-" if info.tx_mbps is None else f"{info.tx_mbps:g}"
        filas = [
            ("Interfaz", info.interfaz or "-"),
            ("Red (SSID)", info.ssid or SSID_OCULTO),
            ("BSSID", info.bssid or "-"),
            ("Señal", f"{col}{info.señal}% ({r.calidad}, {r.dbm} dBm){C['reset']}"),
            ("Canal / banda", f"{'-' if info.canal is None else info.canal} / {r.banda}"),
            ("Radio", info.tipo_radio or "-"),
            ("Velocidad", f"↓ {rx} Mbps   ↑ {tx} Mbps"),
            ("Seguridad", f"{col_seg}{r.nivel_seguridad}{C['reset']} ({info.seguridad or 'N/A'} / {info.cifrado or 'N/A'})"),
        ]
        for clave, valor in filas:
            print(f"  {clave:<14}: {valor}")

    @staticmethod
    def mostrar_perfiles(perfiles: list[PerfilGuardado]):
        C = COLORES
        print(f"\n💾 {C['bold']}Perfiles Wi-Fi guardados{C['reset']}  ({len(perfiles)})")
        if not perfiles:
            print("  No hay perfiles guardados.")
            return
        print(f"  {C['gris']}{'Seguridad':<11} {'Nombre':<30} Conexión{C['reset']}")
        peligrosos = 0
        for p in sorted(perfiles, key=lambda x: x.nombre.lower()):
            col = C["rojo"] if p.es_riesgoso else C["amarillo" if p.nivel_seguridad == "Desconocida" else "verde"]
            aviso = ""
            if p.es_riesgoso and p.auto_conectar:
                peligrosos += 1
                aviso = f"  {C['rojo']}← se conecta sola a una red insegura{C['reset']}"
            print(
                f"  {col}{p.nivel_seguridad:<11}{C['reset']} {_recortar(_limpiar(p.nombre), 30):<30} "
                f"{'auto' if p.auto_conectar else 'manual'}{aviso}"
            )
        if peligrosos:
            print('\n  💡 Para olvidar un perfil inseguro: netsh wlan delete profile name="NOMBRE"')


# ──────────────────────────────────────────────
# Monitor continuo
# ──────────────────────────────────────────────
class Monitor:

    def __init__(
        self,
        scanner: WiFiScanner,
        historial: Optional[Historial],
        filtros: Filtros,
        intervalo: int = 10,
        tabla: Optional[dict] = None,
        oui: Optional[BaseOui] = None,
        auditar: bool = False,
        linea_base: Optional[dict[str, set[str]]] = None,
        alertar: bool = False,
        log_eventos: Optional[Path | str] = None,
    ):
        self.scanner = scanner
        self.historial = historial
        self.filtros = filtros
        self.intervalo = intervalo
        self.tabla = tabla or {}
        self.oui = oui
        self.auditar = auditar
        self.linea_base = linea_base
        self.alertar = alertar
        self.log_eventos = Path(log_eventos) if log_eventos else None

    # -- registro de eventos (JSON Lines) -------------------------------------------------
    def _evento(self, tipo: str, **datos):
        if not self.log_eventos:
            return
        linea = {"timestamp": datetime.now().isoformat(timespec="seconds"), "evento": tipo, **datos}
        try:
            self.log_eventos.parent.mkdir(parents=True, exist_ok=True)
            with self.log_eventos.open("a", encoding="utf-8") as f:
                f.write(json.dumps(linea, ensure_ascii=False) + "\n")
        except OSError as e:
            logger.error("No se pudo escribir el registro de eventos: %s", e)

    @staticmethod
    def _datos(r: RedWiFi) -> dict:
        return {
            "ssid": r.ssid, "bssid": r.bssid, "señal": r.señal,
            "canal": r.canal, "seguridad": r.nivel_seguridad,
        }

    def _registrar_cambios(self, c: Cambios):
        for r in c.nuevas:
            self._evento("nueva", **self._datos(r))
        for r in c.perdidas:
            self._evento("perdida", **self._datos(r))
        for antes, ahora in c.modificadas:
            self._evento("modificada", antes=self._datos(antes), ahora=self._datos(ahora))

    # -- bucle principal -----------------------------------------------------------------
    def iniciar(self, ciclos: int = 0):
        """Escanea indefinidamente (ciclos=0) o N veces."""
        print(f"\n🔄 Monitor iniciado — intervalo: {self.intervalo}s  (Ctrl+C para detener)\n")
        previo: Optional[dict[str, RedWiFi]] = None
        alertados: set[str] = set()
        count = 0
        try:
            while True:
                todas = self.scanner.escanear()
                if todas:
                    if self.oui:
                        self.oui.aplicar(todas)
                    visibles = self.filtros.aplicar(todas)
                    actual = {r.bssid: r for r in todas}
                    conexion = self.scanner.info_conexion()
                    conectado = conexion.bssid.lower() if conexion and conexion.conectado else None

                    os.system("cls" if os.name == "nt" else "clear")
                    Visualizador.mostrar_tabla(visibles, conectado, **self.tabla)

                    hay_alerta = False
                    if previo is not None:
                        # Se siguen los AP que pasan el filtro ahora o antes: bajar de
                        # --min-senal ya no se informa como «red perdida».
                        ids = {r.bssid for r in visibles}
                        ids |= {r.bssid for r in self.filtros.aplicar(list(previo.values()))}
                        cambios = calcular_cambios(
                            {b: r for b, r in previo.items() if b in ids},
                            {b: r for b, r in actual.items() if b in ids},
                        )
                        mostrar_cambios(cambios)
                        self._registrar_cambios(cambios)
                        hay_alerta = bool(cambios.nuevas or cambios.modificadas)

                    if self.auditar:
                        graves = [
                            h for h in Auditor.auditar(todas, self.linea_base, conexion)
                            if h.severidad == "alta"
                        ]
                        if graves:
                            Auditor.mostrar(graves)
                        for h in graves:
                            tipo = re.sub(r"^\d+ ", "", h.titulo)  # sin el contador de AP
                            claves = {f"{tipo}|{r.bssid}" for r in h.redes}
                            if not claves <= alertados:
                                alertados |= claves
                                hay_alerta = True
                                self._evento("hallazgo", severidad=h.severidad, titulo=h.titulo,
                                             bssids=sorted(r.bssid for r in h.redes))

                    if hay_alerta and self.alertar:
                        _beep()
                    if self.historial:
                        self.historial.guardar_escaneo(todas)
                    previo = actual
                else:
                    logger.warning("Escaneo sin resultados; se reintentará.")

                count += 1
                if ciclos and count >= ciclos:
                    break
                time.sleep(self.intervalo)
        except KeyboardInterrupt:
            print("\n⛔ Monitor detenido.")


# ──────────────────────────────────────────────
# CLI
# ──────────────────────────────────────────────
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wifi_scanner",
        description="📡 Escáner y auditor Wi-Fi para Windows (escaneo pasivo con netsh)",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    g = p.add_argument_group("Filtros y orden")
    g.add_argument("--filtrar-ssid", metavar="TEXTO", help="Filtrar por nombre de red (parcial)")
    g.add_argument("--solo-seguras", action="store_true", help="Mostrar solo redes WPA2/WPA3")
    g.add_argument("--banda", choices=["2.4", "5", "6"], help="Mostrar solo una banda (GHz)")
    g.add_argument("--min-senal", type=int, default=0, metavar="%", help="Señal mínima (0-100)")
    g.add_argument("--ordenar", choices=["senal", "ssid", "canal"], default="senal", help="Criterio de orden (default: senal)")
    g.add_argument("--bssid", action="store_true", help="Mostrar columna BSSID (MAC del AP)")
    g.add_argument("--fabricante", action="store_true", help="Mostrar el fabricante del AP (requiere --actualizar-oui una vez)")
    g.add_argument("--distancia", action="store_true", help="Mostrar distancia estimada al AP (orientativa)")

    g = p.add_argument_group("Seguridad")
    g.add_argument("--auditoria", action="store_true", help="Auditoría: WEP/WPA, redes abiertas, gemelos maliciosos (usa todas las redes)\nSale con código 2 si hay hallazgos de severidad alta")
    g.add_argument("--guardar-linea-base", metavar="ARCHIVO", help="Guardar los APs mostrados como confiables (combine con --filtrar-ssid)")
    g.add_argument("--linea-base", metavar="ARCHIVO", help="Con --auditoria: alerta si otro AP anuncia un SSID de la línea base")
    g.add_argument("--conexion", action="store_true", help="Mostrar detalles de la conexión Wi-Fi actual y salir")
    g.add_argument("--redes-guardadas", action="store_true", help="Listar perfiles Wi-Fi guardados y su seguridad (sin contraseñas) y salir")

    g = p.add_argument_group("Análisis y exportación")
    g.add_argument("--canales", action="store_true", help="Mapa de canales y recomendación (usa todas las redes, sin filtros)")
    g.add_argument("--exportar-json", metavar="ARCHIVO", help="Exportar resultados a JSON")
    g.add_argument("--exportar-csv", metavar="ARCHIVO", help="Exportar resultados a CSV")
    g.add_argument("--exportar-html", metavar="ARCHIVO", help="Exportar un reporte HTML autocontenido (incluye auditoría)")
    g.add_argument("--csv-sep", default=",", metavar="SEP", help='Separador CSV (default: ","; use ";" para Excel en español)')
    g.add_argument("--json", action="store_true", help="Imprimir el resultado como JSON por stdout (logs por stderr)")

    g = p.add_argument_group("Monitor")
    g.add_argument("--monitor", action="store_true", help="Modo monitor continuo")
    g.add_argument("--intervalo", type=int, default=10, metavar="SEG", help="Intervalo del monitor (default: 10)")
    g.add_argument("--ciclos", type=int, default=0, metavar="N", help="Cantidad de escaneos del monitor (0 = infinito)")
    g.add_argument("--alertar", action="store_true", help="Aviso sonoro ante redes nuevas, cambios o hallazgos graves")
    g.add_argument("--log-eventos", metavar="ARCHIVO", help="Registrar eventos del monitor (JSON Lines)")

    g = p.add_argument_group("Historial")
    g.add_argument("--historial", action="store_true", help="Mostrar historial de escaneos y salir")
    g.add_argument("--tendencia", metavar="TEXTO", help="Gráfico de señal en el tiempo de las redes cuyo SSID/BSSID contenga TEXTO")
    g.add_argument("--ultimos", type=int, default=40, metavar="N", help="Escaneos considerados por --tendencia (default: 40)")
    g.add_argument("--comparar", nargs="*", type=int, metavar="N", help="Diferencias entre los 2 últimos escaneos, o entre dos números de --historial (ej.: --comparar 12 15)")
    g.add_argument("--archivo-historial", default=str(HISTORIAL_FILE), metavar="RUTA", help=f"Ubicación del historial (default: {HISTORIAL_FILE})")
    g.add_argument("--sin-historial", action="store_true", help="No guardar este escaneo en el historial")

    g = p.add_argument_group("Fabricantes (OUI)")
    g.add_argument("--actualizar-oui", action="store_true", help="Descargar la base de fabricantes de la IEEE y salir")
    g.add_argument("--archivo-oui", default=str(OUI_FILE), metavar="RUTA", help=f"Ubicación de la base OUI (default: {OUI_FILE})")

    g = p.add_argument_group("Salida")
    g.add_argument("--sin-color", action="store_true", help="Desactivar colores ANSI")
    g.add_argument("-v", "--verbose", action="store_true", help="Mostrar mensajes de depuración")
    return p


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.intervalo < 1:
        parser.error("--intervalo debe ser >= 1")
    if args.ultimos < 1:
        parser.error("--ultimos debe ser >= 1")
    if not 0 <= args.min_senal <= 100:
        parser.error("--min-senal debe estar entre 0 y 100")
    if args.comparar is not None and len(args.comparar) not in (0, 2):
        parser.error("--comparar acepta 0 o 2 números (ej.: --comparar 12 15)")
    if args.json and args.monitor:
        parser.error("--json no se puede combinar con --monitor")
    if args.linea_base and not args.auditoria:
        parser.error("--linea-base requiere --auditoria")
    if len(args.csv_sep) != 1 or args.csv_sep in '\r\n"':
        parser.error("--csv-sep debe ser un único carácter")
    if args.monitor and (args.canales or args.guardar_linea_base or args.exportar_json
                         or args.exportar_csv or args.exportar_html):
        parser.error("--monitor no admite --canales, --guardar-linea-base ni --exportar-*")

    _configurar_consola(usar_color=not args.sin_color)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )

    # ── Comandos que no necesitan escanear (funcionan también fuera de Windows) ──
    historial = Historial(Path(args.archivo_historial))
    if args.historial:
        historial.listar_escaneos()
        return 0
    if args.tendencia:
        return Tendencias.mostrar(historial, args.tendencia, args.ultimos)
    if args.comparar is not None:
        a, b = args.comparar if args.comparar else (None, None)
        return Comparador.desde_historial(historial, a, b)

    oui = BaseOui(Path(args.archivo_oui))
    if args.actualizar_oui:
        return 0 if oui.actualizar() else 1

    # ── Comandos que requieren Windows ──
    try:
        scanner = WiFiScanner()
    except PlataformaNoSoportada as e:
        logger.error("%s", e)
        return 1

    if args.conexion or args.redes_guardadas:
        if args.conexion:
            Visualizador.mostrar_conexion(scanner.info_conexion())
        if args.redes_guardadas:
            Visualizador.mostrar_perfiles(scanner.perfiles_guardados())
        return 0

    linea_base = None
    if args.linea_base:
        linea_base = LineaBase.cargar(args.linea_base)
        if linea_base is None:
            return 1

    usar_oui = args.fabricante
    if usar_oui and not oui.disponible:
        logger.warning("No hay base de fabricantes. Descárguela una vez con: python wifi_scanner.py --actualizar-oui")
        usar_oui = False

    filtros = Filtros(
        ssid=args.filtrar_ssid,
        solo_seguras=args.solo_seguras,
        banda=f"{args.banda} GHz" if args.banda else None,
        min_senal=args.min_senal,
        ordenar=args.ordenar,
    )
    guardar = None if args.sin_historial else historial
    opciones_tabla = {
        "mostrar_bssid": args.bssid,
        "mostrar_fabricante": usar_oui,
        "mostrar_distancia": args.distancia,
    }

    if args.monitor:
        Monitor(
            scanner, guardar, filtros, args.intervalo, opciones_tabla,
            oui=oui if usar_oui else None,
            auditar=args.auditoria, linea_base=linea_base,
            alertar=args.alertar, log_eventos=args.log_eventos,
        ).iniciar(args.ciclos)
        return 0

    logger.info("Escaneando redes Wi-Fi…")
    todas = scanner.escanear()
    if usar_oui:
        oui.aplicar(todas)
    redes = filtros.aplicar(todas)
    conexion = scanner.info_conexion()
    conectado = conexion.bssid.lower() if conexion and conexion.conectado else None

    hallazgos = None
    if todas and (args.auditoria or args.exportar_html):
        hallazgos = Auditor.auditar(todas, linea_base, conexion)

    if args.json:
        datos: object = [r.to_dict() for r in redes]
        if args.auditoria:
            datos = {"redes": datos, "hallazgos": [h.to_dict() for h in hallazgos or []]}
        print(json.dumps(datos, indent=2, ensure_ascii=False))
    else:
        Visualizador.mostrar_tabla(redes, conectado, **opciones_tabla)
        if args.auditoria:
            Auditor.mostrar(hallazgos or [])

    if args.canales and not args.json:
        AnalizadorCanales.mostrar_mapa(todas)

    guardados: list[bool] = []
    if args.guardar_linea_base:
        if not args.filtrar_ssid:
            logger.warning("Sin --filtrar-ssid se guardarán TODAS las redes visibles como confiables.")
        guardados.append(LineaBase.guardar(redes, args.guardar_linea_base))

    if args.exportar_json:
        guardados.append(Exportador.a_json(redes, args.exportar_json))
    if args.exportar_csv:
        guardados.append(Exportador.a_csv(redes, args.exportar_csv, args.csv_sep))
    if args.exportar_html:
        guardados.append(Exportador.a_html(redes, args.exportar_html, hallazgos, conexion, todas))

    if guardar and todas:
        guardar.guardar_escaneo(todas)

    if not todas:
        return 1
    if args.auditoria and hallazgos:
        return Auditor.codigo_salida(hallazgos) or int(not all(guardados))
    return int(not all(guardados))


if __name__ == "__main__":
    sys.exit(main())
