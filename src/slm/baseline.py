"""
baseline.py - Clasificador basado en reglas.

Sirve de comparacion frente al SLM y de fallback cuando el modelo no esta
disponible o su salida no se puede validar.
"""

from __future__ import annotations

import json
from typing import Any

from slm.esquema import validar_salida
from slm.taxonomia import (
    PALABRAS_CLAVE_TIPO,
    PLAYBOOK_POR_TIPO,
    resolver_severidad,
    resolver_tipo,
)

SEVERIDAD_POR_TIPO = {
    "fuerza_bruta": "alta",
    "malware_detectado": "critica",
    "escalada_privilegios": "critica",
    "exfiltracion_datos": "critica",
    "escaneo_puertos": "media",
    "phishing": "alta",
    "acceso_anomalo_cloud": "alta",
    "desconocido": "media",
}

RESUMEN_POR_TIPO = {
    "fuerza_bruta": (
        "Se observan multiples fallos de autenticacion compatibles con fuerza bruta "
        "sobre {objetivo}."
    ),
    "malware_detectado": (
        "Hay indicios de malware o archivo sospechoso en {objetivo}."
    ),
    "escalada_privilegios": (
        "Se detecto un intento de escalar privilegios en {objetivo}."
    ),
    "exfiltracion_datos": (
        "Hay una transferencia de datos anomala compatible con exfiltracion desde {objetivo}."
    ),
    "escaneo_puertos": (
        "Se detecto reconocimiento o escaneo de puertos contra {objetivo}."
    ),
    "phishing": (
        "Hay indicios de phishing o recoleccion de credenciales dirigidos a {objetivo}."
    ),
    "acceso_anomalo_cloud": (
        "Se observo un acceso cloud/IAM anomalo asociado a {objetivo}."
    ),
    "desconocido": (
        "La alerta no coincide con un patron claro; requiere triaje manual sobre {objetivo}."
    ),
}


def clasificar_baseline(alerta: dict[str, Any] | Any) -> dict[str, str]:
    """Clasifica una alerta (dict o Alerta) y retorna JSON validado."""
    datos = _a_dict(alerta)
    texto = _texto_alerta(datos)
    tipo = _resolver_tipo(datos, texto)
    severidad = _resolver_severidad(datos, tipo, texto)
    objetivo = _objetivo(datos)
    resumen = RESUMEN_POR_TIPO[tipo].format(objetivo=objetivo)
    if datos.get("ip_origen"):
        resumen = f"{resumen} IP origen {datos['ip_origen']}."
    return validar_salida(
        {
            "tipo": tipo,
            "severidad": severidad,
            "resumen": resumen,
            "accion_recomendada": PLAYBOOK_POR_TIPO[tipo],
        }
    )


def _a_dict(alerta: dict[str, Any] | Any) -> dict[str, Any]:
    if isinstance(alerta, dict):
        return alerta
    if hasattr(alerta, "a_dict"):
        return alerta.a_dict()
    raise TypeError("La alerta debe ser un dict o un objeto Alerta")


def _texto_alerta(datos: dict[str, Any]) -> str:
    partes = [
        str(datos.get("tipo_alerta") or ""),
        str(datos.get("severidad") or ""),
        str(datos.get("usuario_objetivo") or ""),
        str(datos.get("host_objetivo") or ""),
        str(datos.get("log_crudo") or ""),
        str(datos.get("mensaje") or ""),
        json.dumps(datos.get("detalles") or {}, ensure_ascii=False),
    ]
    return " ".join(partes).lower()


def _resolver_tipo(datos: dict[str, Any], texto: str) -> str:
    tipo_declarado = resolver_tipo(datos.get("tipo_alerta") or datos.get("tipo"))
    puntajes = {tipo: 0 for tipo in PALABRAS_CLAVE_TIPO}
    for tipo, claves in PALABRAS_CLAVE_TIPO.items():
        for clave in claves:
            if clave in texto:
                puntajes[tipo] += 1

    mejor = max(puntajes, key=puntajes.get)
    if puntajes[mejor] == 0:
        if tipo_declarado and tipo_declarado != "desconocido":
            return tipo_declarado
        return "desconocido"

    # Si el parser ya trae un tipo conocido y las palabras no lo contradicen
    # con claridad, se respeta el tipo ingerido.
    if (
        tipo_declarado
        and tipo_declarado != "desconocido"
        and puntajes.get(tipo_declarado, 0) >= puntajes[mejor]
    ):
        return tipo_declarado
    if tipo_declarado and tipo_declarado != "desconocido" and puntajes[mejor] == 1:
        return tipo_declarado
    return mejor


def _resolver_severidad(datos: dict[str, Any], tipo: str, texto: str) -> str:
    declarada = resolver_severidad(datos.get("severidad"))
    if declarada:
        # Ajustes simples cuando el log sugiere un caso mas grave.
        if tipo in {
            "malware_detectado",
            "exfiltracion_datos",
            "escalada_privilegios",
        } and declarada in {"baja", "media"}:
            return SEVERIDAD_POR_TIPO[tipo]
        if "ransomware" in texto or "exfiltr" in texto:
            return "critica"
        return declarada
    return SEVERIDAD_POR_TIPO.get(tipo, "media")


def _objetivo(datos: dict[str, Any]) -> str:
    host = datos.get("host_objetivo")
    usuario = datos.get("usuario_objetivo")
    if host and usuario:
        return f"{host} / {usuario}"
    if host:
        return str(host)
    if usuario:
        return str(usuario)
    return "el activo afectado"
