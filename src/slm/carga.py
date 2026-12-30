"""Utilidades de carga compartidas por inferencia y scripts SLM."""

from __future__ import annotations

import json
from pathlib import Path

from slm.constantes import MODELO_BASE_DEFAULT


def modelo_desde_adaptador(ruta: str | Path) -> str | None:
    config = Path(ruta) / "adapter_config.json"
    if not config.exists():
        return None
    try:
        datos = json.loads(config.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    valor = datos.get("base_model_name_or_path")
    return str(valor) if valor else None


def resolver_modelo_base(ruta_adaptador: str | Path, explicito: str | None = None) -> str:
    if explicito:
        return explicito
    return modelo_desde_adaptador(ruta_adaptador) or MODELO_BASE_DEFAULT


def kwargs_dtype(dtype) -> dict:
    """transformers>=4.56 acepta dtype; 4.51-4.55 esperan torch_dtype."""
    try:
        import transformers

        partes = transformers.__version__.split(".")
        major = int(partes[0])
        minor = int(partes[1]) if len(partes) > 1 else 0
    except (ImportError, ValueError):
        return {"torch_dtype": dtype}
    if major > 4 or (major == 4 and minor >= 56):
        return {"dtype": dtype}
    return {"torch_dtype": dtype}
