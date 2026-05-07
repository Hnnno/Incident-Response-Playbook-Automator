"""
parser_alertas.py - Ingesta y parseo de alertas desde distintas fuentes.
Soporta: archivo JSON, diccionario directo y alertas de muestra para demo.
"""

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Generator

from modelos_alerta import Alerta, TipoAlerta, Severidad

logger = logging.getLogger(__name__)


class ParserAlertas:
    """Transforma datos crudos en objetos Alerta normalizados."""

    MAPA_SEVERIDAD = {
        "baja": Severidad.BAJA,
        "media": Severidad.MEDIA,
        "alta": Severidad.ALTA,
        "critica": Severidad.CRITICA,
    }

    MAPA_TIPO = {t.value: t for t in TipoAlerta}

    def desde_dict(self, datos: dict) -> Alerta:
        """Parsea un diccionario crudo y retorna un objeto Alerta."""
        try:
            tipo = self.MAPA_TIPO.get(
                datos.get("tipo_alerta", "").lower(), TipoAlerta.DESCONOCIDO
            )
            severidad = self.MAPA_SEVERIDAD.get(
                datos.get("severidad", "media").lower(), Severidad.MEDIA
            )
            timestamp_raw = datos.get("timestamp")
            timestamp = (
                datetime.fromisoformat(timestamp_raw)
                if timestamp_raw
                else datetime.utcnow()
            )

            return Alerta(
                tipo_alerta=tipo,
                ip_origen=datos.get("ip_origen", "0.0.0.0"),
                timestamp=timestamp,
                severidad=severidad,
                usuario_objetivo=datos.get("usuario_objetivo"),
                host_objetivo=datos.get("host_objetivo"),
                detalles=datos.get("detalles", {}),
            )
        except Exception as e:
            logger.error(f"Error parseando alerta: {e} | Datos: {datos}")
            raise ValueError(f"Alerta invalida: {e}") from e

    def desde_archivo_json(self, ruta: str | Path) -> Generator[Alerta, None, None]:
        """Lee un archivo JSON con una lista de alertas y las parsea una a una."""
        path = Path(ruta)
        if not path.exists():
            raise FileNotFoundError(f"Archivo no encontrado: {ruta}")

        with open(path, "r", encoding="utf-8") as f:
            datos = json.load(f)

        lista = datos if isinstance(datos, list) else [datos]
        for item in lista:
            try:
                yield self.desde_dict(item)
            except ValueError as e:
                logger.warning(f"Saltando alerta invalida: {e}")

    def desde_json_string(self, cadena_json: str) -> Alerta:
        """Parsea una alerta desde una cadena JSON."""
        datos = json.loads(cadena_json)
        return self.desde_dict(datos)


def obtener_alertas_muestra() -> list[Alerta]:
    """Genera alertas de muestra para demo y testing."""
    return [
        Alerta(
            tipo_alerta=TipoAlerta.FUERZA_BRUTA,
            ip_origen="192.168.1.105",
            severidad=Severidad.ALTA,
            usuario_objetivo="administrador",
            host_objetivo="srv-prod-01",
            detalles={
                "intentos_fallidos": 47,
                "ventana_tiempo_segundos": 30,
                "protocolo": "SSH",
                "puerto": 22,
            },
        ),
        Alerta(
            tipo_alerta=TipoAlerta.ESCANEO_PUERTOS,
            ip_origen="10.0.0.88",
            severidad=Severidad.MEDIA,
            host_objetivo="firewall-01",
            detalles={
                "puertos_escaneados": 1024,
                "duracion_segundos": 45,
                "tipo_escaneo": "SYN",
            },
        ),
        Alerta(
            tipo_alerta=TipoAlerta.ESCALADA_PRIVILEGIOS,
            ip_origen="172.16.0.12",
            severidad=Severidad.CRITICA,
            usuario_objetivo="jperez",
            host_objetivo="ws-finanzas-03",
            detalles={
                "proceso": "sudo",
                "proceso_padre": "bash",
                "comando_intentado": "chmod 777 /etc/passwd",
            },
        ),
        Alerta(
            tipo_alerta=TipoAlerta.EXFILTRACION_DATOS,
            ip_origen="203.0.113.42",
            severidad=Severidad.CRITICA,
            host_objetivo="db-servidor-02",
            detalles={
                "bytes_transferidos": 52428800,
                "pais_destino": "Desconocido",
                "protocolo": "HTTPS",
                "proceso": "python3",
            },
        ),
        Alerta(
            tipo_alerta=TipoAlerta.MALWARE_DETECTADO,
            ip_origen="192.168.5.20",
            severidad=Severidad.CRITICA,
            host_objetivo="ws-rrhh-01",
            usuario_objetivo="mgarcia",
            detalles={
                "nombre_archivo": "factura_urgente.exe",
                "hash_archivo": "d41d8cd98f00b204e9800998ecf8427e",
                "motor_deteccion": "ClamAV",
                "familia_malware": "Trojan.GenericKD",
            },
        ),
    ]