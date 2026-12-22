"""
parser_alertas.py - Ingesta y parseo de alertas desde distintas fuentes.
Soporta: archivo JSON, diccionario directo y alertas de muestra para demo.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Generator
from datetime import datetime, timezone
from pathlib import Path
from typing import ClassVar

from modelos_alerta import Alerta, Severidad, TipoAlerta, ahora_utc, validar_ip_origen

logger = logging.getLogger(__name__)

RAIZ_REPO = Path(__file__).resolve().parent.parent
RUTA_ALERTAS_MUESTRA = RAIZ_REPO / "alertas" / "alertas_muestra.json"


class ParserAlertas:
    """Transforma datos crudos en objetos Alerta normalizados."""

    MAPA_SEVERIDAD: ClassVar[dict[str, Severidad]] = {
        "baja": Severidad.BAJA,
        "media": Severidad.MEDIA,
        "alta": Severidad.ALTA,
        "critica": Severidad.CRITICA,
    }

    MAPA_TIPO: ClassVar[dict[str, TipoAlerta]] = {t.value: t for t in TipoAlerta}

    def _normalizar_timestamp(self, timestamp_raw) -> datetime:
        if not timestamp_raw:
            return ahora_utc()
        if isinstance(timestamp_raw, datetime):
            timestamp = timestamp_raw
        else:
            timestamp = datetime.fromisoformat(str(timestamp_raw))
        if timestamp.tzinfo is None:
            return timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(timezone.utc)

    def _resolver_severidad(self, valor) -> Severidad:
        if valor is None or str(valor).strip() == "":
            return Severidad.MEDIA
        clave = str(valor).strip().lower()
        severidad = self.MAPA_SEVERIDAD.get(clave)
        if severidad is None:
            logger.warning(
                "Severidad desconocida %r; se usara 'media' como valor por defecto",
                valor,
            )
            return Severidad.MEDIA
        return severidad

    def desde_dict(self, datos: dict) -> Alerta:
        """Parsea un diccionario crudo y retorna un objeto Alerta."""
        if not isinstance(datos, dict):
            raise TypeError(
                f"Cada alerta debe ser un objeto JSON/dict, se recibio {type(datos).__name__}"
            )
        try:
            tipo_raw = str(datos.get("tipo_alerta", "")).lower()
            tipo = self.MAPA_TIPO.get(tipo_raw, TipoAlerta.DESCONOCIDO)
            if tipo_raw and tipo is TipoAlerta.DESCONOCIDO:
                logger.warning("Tipo de alerta desconocido %r; se usara 'desconocido'", tipo_raw)

            severidad = self._resolver_severidad(datos.get("severidad", "media"))
            timestamp = self._normalizar_timestamp(datos.get("timestamp"))
            ip_origen = validar_ip_origen(datos.get("ip_origen", ""))

            detalles = datos.get("detalles", {})
            if detalles is None:
                detalles = {}
            if not isinstance(detalles, dict):
                raise TypeError("El campo 'detalles' debe ser un objeto/dict")

            return Alerta(
                tipo_alerta=tipo,
                ip_origen=ip_origen,
                timestamp=timestamp,
                severidad=severidad,
                usuario_objetivo=datos.get("usuario_objetivo"),
                host_objetivo=datos.get("host_objetivo"),
                detalles=detalles,
            )
        except (TypeError, ValueError):
            raise
        except Exception as e:
            logger.error("Error parseando alerta: %s | Datos: %s", e, datos)
            raise ValueError(f"Alerta invalida: {e}") from e

    def desde_archivo_json(self, ruta: str | Path) -> Generator[Alerta, None, None]:
        """Lee un archivo JSON con una lista de alertas y las parsea una a una."""
        path = Path(ruta)
        if not path.exists():
            raise FileNotFoundError(f"Archivo no encontrado: {ruta}")

        try:
            with open(path, "r", encoding="utf-8") as f:
                datos = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(
                f"JSON invalido en {path}: {e.msg} (linea {e.lineno}, columna {e.colno})"
            ) from e

        if isinstance(datos, list):
            lista = datos
        elif isinstance(datos, dict):
            lista = [datos]
        else:
            raise TypeError(
                f"El JSON de alertas debe ser un objeto o una lista, se recibio {type(datos).__name__}"
            )

        for indice, item in enumerate(lista, 1):
            if not isinstance(item, dict):
                logger.warning(
                    "Saltando alerta #%s: se esperaba un objeto dict, se recibio %s",
                    indice,
                    type(item).__name__,
                )
                continue
            try:
                yield self.desde_dict(item)
            except (TypeError, ValueError) as e:
                logger.warning("Saltando alerta invalida #%s: %s", indice, e)

    def desde_json_string(self, cadena_json: str) -> Alerta:
        """Parsea una alerta desde una cadena JSON."""
        try:
            datos = json.loads(cadena_json)
        except json.JSONDecodeError as e:
            raise ValueError(
                f"JSON invalido: {e.msg} (linea {e.lineno}, columna {e.colno})"
            ) from e
        return self.desde_dict(datos)


def obtener_alertas_muestra() -> list[Alerta]:
    """Carga las alertas de muestra desde alertas/alertas_muestra.json."""
    parser = ParserAlertas()
    return list(parser.desde_archivo_json(RUTA_ALERTAS_MUESTRA))
