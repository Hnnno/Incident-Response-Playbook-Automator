"""
parser_alertas.py - Ingesta y parseo de alertas desde distintas fuentes.
Soporta: archivo JSON, diccionario directo y alertas de muestra para demo.
"""

from __future__ import annotations

import json
import logging
import math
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

    # Epoch actual en segundos ronda 1e9; en milisegundos, 1e12.
    # 1e12 segundos caeria en el año 33658, asi que el umbral no colisiona
    # con timestamps Unix de exportaciones SIEM/EDR contemporaneas.
    UMBRAL_EPOCH_MILISEGUNDOS: ClassVar[float] = 1_000_000_000_000

    def _normalizar_timestamp(self, timestamp_raw) -> datetime:
        if timestamp_raw is None or timestamp_raw == "":
            return ahora_utc()
        if isinstance(timestamp_raw, datetime):
            timestamp = timestamp_raw
        else:
            timestamp = self._parsear_timestamp(timestamp_raw)
        if timestamp.tzinfo is None:
            return timestamp.replace(tzinfo=timezone.utc)
        return timestamp.astimezone(timezone.utc)

    def _parsear_timestamp(self, timestamp_raw) -> datetime:
        # bool es subclase de int; True/False no son epoch Unix.
        if timestamp_raw is True or timestamp_raw is False:
            raise ValueError(f"Timestamp invalido: {timestamp_raw!r}")

        if isinstance(timestamp_raw, str):
            texto = timestamp_raw.strip()
            if not texto:
                return ahora_utc()
            # ISO-8601 primero: fechas compactas como 20240115 son digit-only
            # y float() las tomaria como epoch de 1970.
            try:
                return datetime.fromisoformat(texto)
            except ValueError:
                epoch = self._extraer_epoch(texto)
                if epoch is not None:
                    return self._datetime_desde_epoch(epoch, timestamp_raw)
                raise ValueError(f"Timestamp invalido: {timestamp_raw!r}")

        epoch = self._extraer_epoch(timestamp_raw)
        if epoch is not None:
            return self._datetime_desde_epoch(epoch, timestamp_raw)

        raise ValueError(f"Timestamp invalido: {timestamp_raw!r}")

    def _extraer_epoch(self, timestamp_raw) -> float | None:
        if timestamp_raw is True or timestamp_raw is False:
            return None
        if isinstance(timestamp_raw, (int, float)):
            numero = float(timestamp_raw)
            if not math.isfinite(numero):
                raise ValueError(f"Timestamp invalido: {timestamp_raw!r}")
            return numero
        if isinstance(timestamp_raw, str):
            texto = timestamp_raw.strip()
            if not texto:
                return None
            try:
                numero = float(texto)
            except ValueError:
                return None
            if not math.isfinite(numero):
                raise ValueError(f"Timestamp invalido: {timestamp_raw!r}")
            return numero
        return None

    def _datetime_desde_epoch(self, epoch: float, original) -> datetime:
        segundos = (
            epoch / 1000.0 if abs(epoch) >= self.UMBRAL_EPOCH_MILISEGUNDOS else epoch
        )
        try:
            return datetime.fromtimestamp(segundos, tz=timezone.utc)
        except (OverflowError, OSError, ValueError) as exc:
            raise ValueError(f"Timestamp invalido: {original!r}") from exc

    def _normalizar_tipo_alerta(self, valor) -> str:
        if valor is None:
            return ""
        return "_".join(str(valor).strip().lower().replace("-", "_").split())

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
            tipo_raw = self._normalizar_tipo_alerta(datos.get("tipo_alerta"))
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
