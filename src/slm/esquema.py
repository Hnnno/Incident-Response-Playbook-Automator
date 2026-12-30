"""
esquema.py - Validacion de la salida JSON del clasificador SLM.

No depende de jsonschema para que CI siga liviano.
"""

from __future__ import annotations

from slm.taxonomia import SEVERIDADES, TIPOS_INCIDENTE

CAMPOS_SALIDA: tuple[str, ...] = (
    "tipo",
    "severidad",
    "resumen",
    "accion_recomendada",
)

LONGITUD_MIN_TEXTO = 12
LONGITUD_MAX_RESUMEN = 600
LONGITUD_MAX_ACCION = 600

ESQUEMA_SALIDA: dict = {
    "type": "object",
    "required": list(CAMPOS_SALIDA),
    "additionalProperties": True,
    "properties": {
        "tipo": {"type": "string", "enum": list(TIPOS_INCIDENTE)},
        "severidad": {"type": "string", "enum": list(SEVERIDADES)},
        "resumen": {
            "type": "string",
            "minLength": LONGITUD_MIN_TEXTO,
            "maxLength": LONGITUD_MAX_RESUMEN,
        },
        "accion_recomendada": {
            "type": "string",
            "minLength": LONGITUD_MIN_TEXTO,
            "maxLength": LONGITUD_MAX_ACCION,
        },
    },
}


class ErrorEsquema(ValueError):
    """La salida no cumple el esquema de clasificacion."""


def validar_salida(datos: object) -> dict:
    """
    Valida y recorta la salida al esquema publico.

    Retorna un dict solo con los cuatro campos canonicos.
    Lanza ErrorEsquema si falta un campo o el valor no es admisible.
    """
    if not isinstance(datos, dict):
        raise ErrorEsquema(
            f"La salida debe ser un objeto JSON, se recibio {type(datos).__name__}"
        )

    faltantes = [campo for campo in CAMPOS_SALIDA if campo not in datos]
    if faltantes:
        raise ErrorEsquema(f"Faltan campos obligatorios: {', '.join(faltantes)}")

    tipo = datos["tipo"]
    severidad = datos["severidad"]
    resumen = datos["resumen"]
    accion = datos["accion_recomendada"]

    if not isinstance(tipo, str) or tipo not in TIPOS_INCIDENTE:
        raise ErrorEsquema(f"tipo invalido: {tipo!r}")
    if not isinstance(severidad, str) or severidad not in SEVERIDADES:
        raise ErrorEsquema(f"severidad invalida: {severidad!r}")
    if not isinstance(resumen, str) or not resumen.strip():
        raise ErrorEsquema("resumen debe ser un string no vacio")
    if not isinstance(accion, str) or not accion.strip():
        raise ErrorEsquema("accion_recomendada debe ser un string no vacio")

    resumen = " ".join(resumen.split())
    accion = " ".join(accion.split())
    if len(resumen) < LONGITUD_MIN_TEXTO:
        raise ErrorEsquema("resumen demasiado corto")
    if len(accion) < LONGITUD_MIN_TEXTO:
        raise ErrorEsquema("accion_recomendada demasiado corta")
    if len(resumen) > LONGITUD_MAX_RESUMEN:
        resumen = resumen[: LONGITUD_MAX_RESUMEN - 1].rstrip() + "…"
    if len(accion) > LONGITUD_MAX_ACCION:
        accion = accion[: LONGITUD_MAX_ACCION - 1].rstrip() + "…"

    return {
        "tipo": tipo,
        "severidad": severidad,
        "resumen": resumen,
        "accion_recomendada": accion,
    }


def es_salida_valida(datos: object) -> bool:
    try:
        validar_salida(datos)
    except ErrorEsquema:
        return False
    return True
