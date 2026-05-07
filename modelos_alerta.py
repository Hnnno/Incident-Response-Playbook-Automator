"""
modelos_alerta.py - Definicion de modelos de datos para alertas de seguridad.
Cada tipo de alerta mapea directamente a un playbook en playbooks.yaml.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
from enum import Enum


class TipoAlerta(str, Enum):
    FUERZA_BRUTA          = "fuerza_bruta"
    MALWARE_DETECTADO     = "malware_detectado"
    ESCALADA_PRIVILEGIOS  = "escalada_privilegios"
    EXFILTRACION_DATOS    = "exfiltracion_datos"
    ESCANEO_PUERTOS       = "escaneo_puertos"
    DESCONOCIDO           = "desconocido"


class Severidad(str, Enum):
    BAJA    = "baja"
    MEDIA   = "media"
    ALTA    = "alta"
    CRITICA = "critica"


@dataclass
class Alerta:
    tipo_alerta: TipoAlerta
    ip_origen: str
    timestamp: datetime = field(default_factory=datetime.utcnow)
    severidad: Severidad = Severidad.MEDIA
    usuario_objetivo: Optional[str] = None
    host_objetivo: Optional[str] = None
    detalles: dict = field(default_factory=dict)
    id_alerta: str = field(init=False)

    def __post_init__(self):
        ts = self.timestamp.strftime("%Y%m%d%H%M%S")
        ip_formateada = self.ip_origen.replace(".", "_")
        self.id_alerta = f"{self.tipo_alerta.value.upper()}_{ts}_{ip_formateada}"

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
    timestamp: datetime = field(default_factory=datetime.utcnow)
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
    iniciado_en: datetime = field(default_factory=datetime.utcnow)
    completado_en: Optional[datetime] = None

    @property
    def todo_exitoso(self) -> bool:
        return all(r.exitoso for r in self.resultados)

    @property
    def acciones_fallidas(self) -> list[ResultadoAccion]:
        return [r for r in self.resultados if not r.exitoso]

    def finalizar(self):
        self.completado_en = datetime.utcnow()

    def a_dict(self) -> dict:
        return {
            "alerta": self.alerta.a_dict(),
            "playbook": self.nombre_playbook,
            "mitre_ttp": self.mitre_ttp,
            "resultados": [r.a_dict() for r in self.resultados],
            "iniciado_en": self.iniciado_en.isoformat(),
            "completado_en": self.completado_en.isoformat() if self.completado_en else None,
            "todo_exitoso": self.todo_exitoso,
            "cantidad_fallidos": len(self.acciones_fallidas),
        }