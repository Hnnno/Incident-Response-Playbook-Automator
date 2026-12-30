"""
inferencia.py - Clasifica una alerta y retorna JSON validado.

Orden de resolucion:
1. Si hay un generador/modelo disponible, se pide JSON y se repara.
2. Si el modelo no esta, falla o la salida no valida, se usa el baseline.
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

from modelos_alerta import RAIZ_REPO
from slm.baseline import clasificar_baseline
from slm.constantes import MODELO_BASE_DEFAULT
from slm.esquema import ErrorEsquema, es_salida_valida, validar_salida
from slm.prompt import construir_mensajes
from slm.reparar import parsear_y_reparar

logger = logging.getLogger(__name__)

RUTA_ADAPTADOR_DEFAULT = RAIZ_REPO / "output" / "slm-lora"

GeneradorTexto = Callable[[list[dict[str, str]]], str]


def analizar_alerta(
    alerta: dict[str, Any] | Any,
    *,
    modo: str = "auto",
    generador: GeneradorTexto | None = None,
    ruta_adaptador: str | Path | None = None,
    modelo_base: str | None = None,
) -> dict[str, str]:
    """
    Hook principal para el pipeline.

    `alerta` puede ser un dict crudo, un dict ya parseado o un objeto Alerta.
    `modo`:
      - baseline: solo reglas
      - modelo: exige modelo; si no hay, cae a baseline y deja constancia en log
      - auto: modelo si se puede cargar; si no, baseline
    """
    datos = normalizar_entrada(alerta)
    respaldo = clasificar_baseline(datos)
    modo = (modo or "auto").strip().lower()

    if modo == "baseline":
        return respaldo

    generador_efectivo = generador
    if generador_efectivo is None and modo in {"auto", "modelo"}:
        generador_efectivo = _cargar_generador_si_posible(
            ruta_adaptador=ruta_adaptador,
            modelo_base=modelo_base,
            exigir=(modo == "modelo"),
        )

    if generador_efectivo is None:
        if modo == "modelo":
            logger.warning("SLM no disponible; se usa el clasificador baseline")
        return respaldo

    try:
        texto = generador_efectivo(construir_mensajes(datos))
    except Exception as exc:  # noqa: BLE001 - fallback operativo
        logger.warning("Fallo la generacion del SLM (%s); se usa baseline", exc)
        return respaldo

    try:
        reparado = parsear_y_reparar(texto, respaldo=respaldo)
        return validar_salida(reparado)
    except (ErrorEsquema, ValueError, TypeError) as exc:
        logger.warning("Salida SLM invalida (%s); se usa baseline", exc)
        return respaldo


def analizar_desde_parser(
    alerta_parseada: Any,
    log_crudo: str | None = None,
    **kwargs: Any,
) -> dict[str, str]:
    """Integra la salida de ParserAlertas (objeto Alerta) con el clasificador."""
    datos = normalizar_entrada(alerta_parseada)
    if log_crudo:
        datos["log_crudo"] = log_crudo
    return analizar_alerta(datos, **kwargs)


def normalizar_entrada(alerta: dict[str, Any] | Any) -> dict[str, Any]:
    if isinstance(alerta, dict):
        datos = dict(alerta)
        if "alerta" in datos and isinstance(datos["alerta"], dict) and "objetivo" in datos:
            # Registro del dataset sintetico
            interno = dict(datos["alerta"])
            interno.setdefault("log_crudo", datos.get("log_crudo"))
            interno.setdefault("fuente_sensor", datos.get("fuente_sensor"))
            return interno
        return datos
    if hasattr(alerta, "a_dict"):
        return alerta.a_dict()
    raise TypeError("La alerta debe ser un dict, un registro de dataset o un objeto Alerta")


def salida_cruda_es_valida(texto: str) -> bool:
    try:
        from slm.reparar import extraer_json

        return es_salida_valida(extraer_json(texto))
    except (ValueError, TypeError):
        return False


def _modelo_desde_adaptador(ruta: Path) -> str | None:
    config = ruta / "adapter_config.json"
    if not config.exists():
        return None
    try:
        datos = json.loads(config.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    valor = datos.get("base_model_name_or_path")
    return str(valor) if valor else None


def _cargar_generador_si_posible(
    ruta_adaptador: str | Path | None,
    modelo_base: str | None,
    exigir: bool,
) -> GeneradorTexto | None:
    ruta = Path(
        ruta_adaptador
        or os.environ.get("SLM_ADAPTADOR")
        or RUTA_ADAPTADOR_DEFAULT
    )
    modelo = (
        modelo_base
        or os.environ.get("SLM_MODELO_BASE")
        or _modelo_desde_adaptador(ruta)
        or MODELO_BASE_DEFAULT
    )
    if not ruta.exists():
        if exigir:
            logger.warning("No existe el adaptador SLM en %s", ruta)
        return None
    try:
        from slm.modelo import cargar_generador
    except ImportError:
        if exigir:
            logger.warning("Dependencias SLM no instaladas (requirements-slm.txt)")
        return None
    try:
        return cargar_generador(modelo_base=modelo, ruta_adaptador=ruta)
    except Exception as exc:  # noqa: BLE001 - fallback operativo
        logger.warning("No se pudo cargar el SLM: %s", exc)
        return None
