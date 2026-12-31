"""
prompt.py - Instrucciones de sistema y serializacion de alertas para el SLM.
"""

from __future__ import annotations

import json
from typing import Any

from slm.taxonomia import SEVERIDADES, TIPOS_INCIDENTE

PROMPT_SISTEMA = (
    "Eres un analista SOC. Clasificas alertas de seguridad y respondes SOLO "
    "con un objeto JSON valido, sin markdown ni texto extra. "
    "Campos obligatorios: tipo, severidad, resumen, accion_recomendada. "
    f"tipo debe ser uno de: {', '.join(TIPOS_INCIDENTE)}. "
    f"severidad debe ser una de: {', '.join(SEVERIDADES)}. "
    "resumen y accion_recomendada van en espanol, en 1 o 2 frases. "
    "Si la alerta es ambigua, elige el tipo mas probable y dilo en el resumen."
)


def alerta_a_texto(alerta: dict[str, Any]) -> str:
    """Serializa una alerta (parseada o cruda) para el prompt de usuario."""
    serializable = _hacer_serializable(alerta)
    return json.dumps(serializable, ensure_ascii=False, indent=2, sort_keys=True)


def construir_mensajes(alerta: dict[str, Any]) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": PROMPT_SISTEMA},
        {
            "role": "user",
            "content": (
                "Clasifica esta alerta y propone el siguiente paso del playbook.\n"
                "DATOS SINTETICOS O DE LABORATORIO: no asumas que es un incidente real.\n\n"
                f"{alerta_a_texto(alerta)}"
            ),
        },
    ]


def construir_ejemplo_entrenamiento(
    alerta: dict[str, Any], objetivo: dict[str, str]
) -> dict[str, Any]:
    mensajes = construir_mensajes(alerta)
    mensajes.append(
        {
            "role": "assistant",
            "content": json.dumps(objetivo, ensure_ascii=False, separators=(",", ":")),
        }
    )
    return {"messages": mensajes}


def _hacer_serializable(valor: Any) -> Any:
    if isinstance(valor, dict):
        return {str(k): _hacer_serializable(v) for k, v in valor.items()}
    if isinstance(valor, (list, tuple)):
        return [_hacer_serializable(v) for v in valor]
    if hasattr(valor, "isoformat"):
        try:
            return valor.isoformat()
        except (TypeError, ValueError):
            return str(valor)
    if isinstance(valor, (str, int, float, bool)) or valor is None:
        return valor
    return str(valor)
