"""
reparar.py - Parseo tolerante y reparacion de la salida del modelo.
"""

from __future__ import annotations

import json
import re
from typing import Any

from slm.esquema import ErrorEsquema, validar_salida
from slm.taxonomia import (
    PLAYBOOK_POR_TIPO,
    SEVERIDADES,
    TIPOS_INCIDENTE,
    resolver_severidad,
    resolver_tipo,
)

PATRON_BLOQUE_JSON = re.compile(r"\{.*\}", re.DOTALL)
PATRON_CAMPO = re.compile(
    r'["\']?(tipo|severidad|resumen|accion_recomendada|accion|playbook)["\']?\s*[:=]\s*'
    r'(?:"([^"]*)"|\'([^\']*)\'|([^,\n}]+))',
    re.IGNORECASE,
)


def extraer_json(texto: str) -> Any:
    """Intenta json.loads; si falla, recorta el primer objeto {...}."""
    if texto is None:
        raise ValueError("salida vacia")
    bruto = str(texto).strip()
    if not bruto:
        raise ValueError("salida vacia")

    candidatos = [bruto]
    if bruto.startswith("```"):
        sin_cerca = re.sub(r"^```(?:json)?\s*", "", bruto, flags=re.IGNORECASE)
        sin_cerca = re.sub(r"\s*```$", "", sin_cerca)
        candidatos.append(sin_cerca.strip())

    match = PATRON_BLOQUE_JSON.search(bruto)
    if match:
        candidatos.append(match.group(0))

    ultimo_error: Exception | None = None
    for candidato in candidatos:
        try:
            return json.loads(candidato)
        except json.JSONDecodeError as exc:
            ultimo_error = exc
            reparado = _reparar_json_casi_valido(candidato)
            if reparado is not None:
                try:
                    return json.loads(reparado)
                except json.JSONDecodeError as exc2:
                    ultimo_error = exc2
    raise ValueError(f"JSON invalido: {ultimo_error}")


def parsear_y_reparar(
    texto: str,
    respaldo: dict[str, str] | None = None,
) -> dict[str, str]:
    """
    Parsea la salida del modelo y repara campos hasta cumplir el esquema.

    Si no se puede recuperar un JSON usable, usa `respaldo` (tipicamente
    la clasificacion baseline) y completa resumen/accion.
    """
    datos: dict[str, Any] = {}
    try:
        cargado = extraer_json(texto)
        if isinstance(cargado, dict):
            datos = cargado
        elif isinstance(cargado, list) and cargado and isinstance(cargado[0], dict):
            datos = cargado[0]
    except ValueError:
        datos = _extraer_campos_sueltos(texto)

    if _parece_alerta_eco(datos):
        if respaldo is None:
            raise ValueError("la salida repite la alerta y no trae clasificacion")
        return validar_salida(_normalizar_campos(respaldo, respaldo=respaldo))

    reparado = _normalizar_campos(datos, respaldo=respaldo)
    try:
        return validar_salida(reparado)
    except ErrorEsquema:
        if respaldo is None:
            raise
        return validar_salida(_normalizar_campos(respaldo, respaldo=respaldo))


def _reparar_json_casi_valido(texto: str) -> str | None:
    candidato = texto.strip()
    if not candidato:
        return None
    candidato = candidato.replace("'", '"')
    candidato = re.sub(r",\s*}", "}", candidato)
    candidato = re.sub(r",\s*]", "]", candidato)
    candidato = re.sub(r"\bNone\b", "null", candidato)
    candidato = re.sub(r"\bTrue\b", "true", candidato)
    candidato = re.sub(r"\bFalse\b", "false", candidato)
    return candidato


def _extraer_campos_sueltos(texto: str) -> dict[str, str]:
    hallados: dict[str, str] = {}
    if not texto:
        return hallados
    for match in PATRON_CAMPO.finditer(str(texto)):
        clave = match.group(1).lower()
        valor = next((g for g in match.groups()[1:] if g is not None), "")
        hallados[clave] = valor.strip()
    return hallados


def _normalizar_campos(
    datos: dict[str, Any],
    respaldo: dict[str, str] | None,
) -> dict[str, str]:
    respaldo = respaldo or {}
    tipo = resolver_tipo(
        datos.get("tipo") or datos.get("tipo_incidente") or datos.get("tipo_alerta")
    )
    if tipo is None:
        tipo = resolver_tipo(respaldo.get("tipo")) or "desconocido"

    severidad = resolver_severidad(datos.get("severidad"))
    if severidad is None:
        severidad = resolver_severidad(respaldo.get("severidad")) or "media"

    resumen = _texto_o_none(datos.get("resumen") or datos.get("summary"))
    if resumen is None:
        resumen = _texto_o_none(respaldo.get("resumen"))
    if resumen is None:
        resumen = (
            f"Alerta clasificada como {tipo} con severidad {severidad}. "
            "Revisar evidencia en el SIEM antes de contener."
        )

    accion = _texto_o_none(
        datos.get("accion_recomendada")
        or datos.get("accion")
        or datos.get("playbook")
        or datos.get("siguiente_paso")
    )
    if accion is None or _es_etiqueta_corta(accion):
        accion = _texto_o_none(respaldo.get("accion_recomendada"))
    if accion is None or _es_etiqueta_corta(accion):
        accion = PLAYBOOK_POR_TIPO[tipo]

    return {
        "tipo": tipo,
        "severidad": severidad,
        "resumen": resumen,
        "accion_recomendada": accion,
    }


def _texto_o_none(valor: object) -> str | None:
    if valor is None:
        return None
    texto = " ".join(str(valor).split())
    return texto or None


def _parece_alerta_eco(datos: dict[str, Any]) -> bool:
    """True si el modelo devolvio la alerta de entrada en vez de una clasificacion."""
    if not datos:
        return False
    if any(
        datos.get(clave)
        for clave in (
            "tipo",
            "tipo_incidente",
            "resumen",
            "summary",
            "accion_recomendada",
            "accion",
            "playbook",
            "siguiente_paso",
        )
    ):
        return False
    return any(clave in datos for clave in ("tipo_alerta", "ip_origen", "detalles", "log_crudo"))


def json_estricto_valido(texto: str) -> bool:
    """True solo si el texto es JSON estricto y cumple el esquema, sin reparar."""
    from slm.esquema import es_salida_valida

    if texto is None:
        return False
    bruto = str(texto).strip()
    if bruto.startswith("```"):
        bruto = re.sub(r"^```(?:json)?\s*", "", bruto, flags=re.IGNORECASE)
        bruto = re.sub(r"\s*```$", "", bruto).strip()
    try:
        datos = json.loads(bruto)
    except json.JSONDecodeError:
        return False
    return es_salida_valida(datos)


def _es_etiqueta_corta(texto: str) -> bool:
    clave = texto.strip().lower().replace("-", "_").replace(" ", "_")
    if clave in TIPOS_INCIDENTE or clave in SEVERIDADES:
        return True
    return len(texto.split()) < 4
