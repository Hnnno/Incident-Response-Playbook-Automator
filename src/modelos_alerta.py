"""
modelos_alerta.py - Definicion de modelos de datos para alertas de seguridad.
Cada tipo de alerta mapea directamente a un playbook en playbooks.yaml.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from uuid import uuid4

PATRON_ID_SEGURO = re.compile(r"[^A-Za-z0-9_-]+")
PATRON_ID_VALIDO = re.compile(r"^[A-Za-z0-9_-]+$")
RAIZ_REPO = Path(__file__).resolve().parent.parent


def resolver_ruta(ruta: str | Path, base: Path = RAIZ_REPO) -> Path:
    """Resuelve rutas relativas contra la raiz del repositorio."""
    path = Path(ruta)
    if path.is_absolute():
        return path
    return (base / path).resolve()


def ahora_utc() -> datetime:
    """Retorna el instante actual como datetime timezone-aware en UTC."""
    return datetime.now(timezone.utc)


def validar_ip_origen(ip_origen: str) -> str:
    """Valida y normaliza una direccion IP. Lanza ValueError si es invalida."""
    if ip_origen is None or str(ip_origen).strip() == "":
        raise ValueError("ip_origen es obligatorio y debe ser una direccion IP valida")
    try:
        return str(ipaddress.ip_address(str(ip_origen).strip()))
    except ValueError as exc:
        raise ValueError(f"ip_origen invalida: {ip_origen!r}") from exc


def sanitizar_id_alerta(valor: str) -> str:
    """Restringe un identificador a [A-Za-z0-9_-] para usarlo en nombres de archivo."""
    sanitizado = PATRON_ID_SEGURO.sub("_", str(valor)).strip("_")
    if not sanitizado or not PATRON_ID_VALIDO.fullmatch(sanitizado):
        raise ValueError(f"Identificador de alerta invalido tras sanitizar: {valor!r}")
    return sanitizado


def ruta_segura(directorio_base: str | Path, nombre_archivo: str) -> Path:
    """
    Resuelve un archivo dentro de directorio_base y rechaza path traversal.
    """
    if not nombre_archivo or Path(nombre_archivo).is_absolute():
        raise ValueError(f"Nombre de archivo inseguro: {nombre_archivo!r}")

    base = Path(directorio_base).resolve()
    ruta_resuelta = (base / nombre_archivo).resolve()
    if not ruta_resuelta.is_relative_to(base):
        raise ValueError(
            f"Ruta fuera del directorio permitido: {ruta_resuelta} (base: {base})"
        )
    return ruta_resuelta


class TipoAlerta(str, Enum):
    FUERZA_BRUTA = "fuerza_bruta"
    MALWARE_DETECTADO = "malware_detectado"
    ESCALADA_PRIVILEGIOS = "escalada_privilegios"
    EXFILTRACION_DATOS = "exfiltracion_datos"
    ESCANEO_PUERTOS = "escaneo_puertos"
    PHISHING = "phishing"
    ACCESO_ANOMALO_CLOUD = "acceso_anomalo_cloud"
    DESCONOCIDO = "desconocido"


class Severidad(str, Enum):
    BAJA = "baja"
    MEDIA = "media"
    ALTA = "alta"
    CRITICA = "critica"


@dataclass
class Alerta:
    tipo_alerta: TipoAlerta
    ip_origen: str
    timestamp: datetime = field(default_factory=ahora_utc)
    severidad: Severidad = Severidad.MEDIA
    usuario_objetivo: str | None = None
    host_objetivo: str | None = None
    detalles: dict = field(default_factory=dict)
    id_alerta: str = field(init=False)

    def __post_init__(self):
        self.ip_origen = validar_ip_origen(self.ip_origen)
        if self.timestamp.tzinfo is None:
            self.timestamp = self.timestamp.replace(tzinfo=timezone.utc)
        else:
            self.timestamp = self.timestamp.astimezone(timezone.utc)

        ts = self.timestamp.strftime("%Y%m%d%H%M%S")
        ip_formateada = self.ip_origen.replace(".", "_").replace(":", "_")
        sufijo = uuid4().hex[:8]
        bruto = f"{self.tipo_alerta.value.upper()}_{ts}_{ip_formateada}_{sufijo}"
        self.id_alerta = sanitizar_id_alerta(bruto)

    def a_dict(self) -> dict:
        return {
            "id_alerta": self.id_alerta,
            "tipo_alerta": self.tipo_alerta.value,
            "ip_origen": self.ip_origen,
            "timestamp": self.timestamp.isoformat(),
            "severidad": self.severidad.value,
            "usuario_objetivo": self.usuario_objetivo,
            "host_objetivo": self.host_objetivo,
            "detalles": self.detalles,
        }


@dataclass
class ResultadoAccion:
    nombre_accion: str
    exitoso: bool
    mensaje: str
    timestamp: datetime = field(default_factory=ahora_utc)
    simulacion: bool = False

    def a_dict(self) -> dict:
        return {
            "accion": self.nombre_accion,
            "exitoso": self.exitoso,
            "mensaje": self.mensaje,
            "timestamp": self.timestamp.isoformat(),
            "simulacion": self.simulacion,
        }


@dataclass
class ReporteEjecucion:
    alerta: Alerta
    nombre_playbook: str
    mitre_ttp: str
    resultados: list[ResultadoAccion] = field(default_factory=list)
    iniciado_en: datetime = field(default_factory=ahora_utc)
    completado_en: datetime | None = None

    @property
    def todo_exitoso(self) -> bool:
        return bool(self.resultados) and all(r.exitoso for r in self.resultados)

    @property
    def acciones_fallidas(self) -> list[ResultadoAccion]:
        return [r for r in self.resultados if not r.exitoso]

    def finalizar(self):
        self.completado_en = ahora_utc()

    def a_dict(self) -> dict:
        return {
            "alerta": self.alerta.a_dict(),
            "playbook": self.nombre_playbook,
            "mitre_ttp": self.mitre_ttp,
            "resultados": [r.a_dict() for r in self.resultados],
            "iniciado_en": self.iniciado_en.isoformat(),
            "completado_en": (
                self.completado_en.isoformat() if self.completado_en else None
            ),
            "todo_exitoso": self.todo_exitoso,
            "cantidad_fallidos": len(self.acciones_fallidas),
        }
