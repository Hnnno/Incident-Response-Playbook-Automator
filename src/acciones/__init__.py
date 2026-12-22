"""
acciones/__init__.py - Registro central de todas las acciones de respuesta.
Cada funcion recibe la alerta y los parametros definidos en el playbook.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import smtplib
import subprocess
from collections.abc import Callable
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from uuid import uuid4

import requests
from requests.auth import HTTPBasicAuth

from modelos_alerta import (
    Alerta,
    ResultadoAccion,
    ahora_utc,
    resolver_ruta,
    ruta_segura,
    sanitizar_id_alerta,
    validar_ip_origen,
)

logger = logging.getLogger(__name__)

TIMEOUT_DEFAULT = 15
PATRON_CADENA_IPTABLES = re.compile(r"^[A-Za-z0-9_-]{1,28}$")
REDES_PRIVADAS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)
SISTEMAS_TICKET_SOPORTADOS = {"jira", "simulado"}
SISTEMAS_FIREWALL_SOPORTADOS = {"iptables", "simulado"}


def _timeout(configuracion: dict, *claves: str, default: int = TIMEOUT_DEFAULT) -> int:
    actual = configuracion
    for clave in claves:
        if not isinstance(actual, dict):
            return default
        actual = actual.get(clave, default if clave == claves[-1] else {})
    try:
        valor = int(actual)
    except (TypeError, ValueError):
        return default
    return valor if valor > 0 else default


def _en_simulacion(configuracion: dict) -> bool:
    return bool(configuracion.get("general", {}).get("simulacion", True))


def ip_esta_protegida(ip_origen: str, configuracion: dict) -> tuple[bool, str]:
    """Determina si una IP no debe bloquearse (loopback, privada, lista, etc.)."""
    ip = ipaddress.ip_address(ip_origen)
    cfg_fw = configuracion.get("firewall", {}) or {}

    if ip.is_loopback:
        return True, "loopback"
    if ip.is_link_local:
        return True, "link-local"
    if ip.is_multicast:
        return True, "multicast"
    if ip.is_unspecified:
        return True, "no especificada"
    if ip.is_reserved:
        return True, "reservada"

    for item in cfg_fw.get("ips_protegidas", []) or []:
        texto = str(item).strip()
        if not texto:
            continue
        try:
            if "/" in texto:
                if ip in ipaddress.ip_network(texto, strict=False):
                    return True, f"lista ips_protegidas ({texto})"
            elif ip == ipaddress.ip_address(texto):
                return True, f"lista ips_protegidas ({texto})"
        except ValueError:
            logger.warning("Entrada invalida en firewall.ips_protegidas: %r", item)

    if not cfg_fw.get("permitir_ips_privadas", False):
        for red in REDES_PRIVADAS:
            if ip.version == red.version and ip in red:
                return (
                    True,
                    "privada; habilitar firewall.permitir_ips_privadas para bloquearla",
                )

    return False, ""


def _validar_ip_accion(alerta: Alerta, nombre_accion: str) -> tuple[str | None, ResultadoAccion | None]:
    try:
        ip = validar_ip_origen(alerta.ip_origen)
        return ip, None
    except ValueError as e:
        return None, ResultadoAccion(nombre_accion, False, str(e), simulacion=False)


# ------------------------------------------------------------------
# ACCIONES DE FIREWALL
# ------------------------------------------------------------------

def bloquear_ip(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Bloquea una IP en el firewall. Soporta iptables y modo simulado."""
    ip, error = _validar_ip_accion(alerta, "bloquear_ip")
    if error:
        return error

    protegida, motivo = ip_esta_protegida(ip, configuracion)
    if protegida:
        return ResultadoAccion(
            "bloquear_ip",
            False,
            f"IP {ip} rechazada: direccion protegida ({motivo})",
            simulacion=_en_simulacion(configuracion),
        )

    duracion = parametros.get("duracion_minutos", 60)
    razon = parametros.get("razon", "Bloqueo automatico")
    simulacion = _en_simulacion(configuracion)
    cfg_fw = configuracion.get("firewall", {}) or {}
    sistema_fw = str(cfg_fw.get("sistema", "simulado")).lower()
    modo_simulado_fw = bool(cfg_fw.get("modo_simulado", True))
    cfg_iptables = cfg_fw.get("iptables", {}) or {}
    cadena = str(cfg_iptables.get("cadena", "INPUT"))
    requiere_sudo = bool(cfg_iptables.get("requiere_sudo", True))
    nota_duracion = (
        f"duracion_minutos={duracion} requiere expiracion externa "
        "(iptables no elimina la regla automaticamente)"
    )

    if not PATRON_CADENA_IPTABLES.fullmatch(cadena):
        return ResultadoAccion(
            "bloquear_ip",
            False,
            f"Nombre de cadena iptables inseguro o invalido: {cadena!r}",
            simulacion=simulacion,
        )

    if simulacion or modo_simulado_fw or sistema_fw == "simulado":
        mensaje = (
            f"[SIMULACION] iptables -I {cadena} -s {ip} -j DROP "
            f"| Duracion: {duracion} min | Razon: {razon} | {nota_duracion}"
        )
        logger.warning("[FIREWALL SIMULADO] Bloqueando IP %s por %s minutos", ip, duracion)
        return ResultadoAccion("bloquear_ip", True, mensaje, simulacion=True)

    if sistema_fw not in SISTEMAS_FIREWALL_SOPORTADOS:
        return ResultadoAccion(
            "bloquear_ip",
            False,
            f"Sistema de firewall no soportado en modo real: {sistema_fw}",
            simulacion=False,
        )

    comando = ["iptables", "-I", cadena, "-s", ip, "-j", "DROP"]
    if requiere_sudo:
        comando = ["sudo", *comando]

    try:
        subprocess.run(
            comando,
            check=True,
            capture_output=True,
            text=True,
        )
        return ResultadoAccion(
            "bloquear_ip",
            True,
            f"IP {ip} bloqueada en iptables (cadena {cadena}). {nota_duracion}",
            simulacion=False,
        )
    except subprocess.CalledProcessError as e:
        return ResultadoAccion(
            "bloquear_ip",
            False,
            f"Error ejecutando iptables: {e.stderr}",
            simulacion=False,
        )
    except FileNotFoundError as e:
        return ResultadoAccion(
            "bloquear_ip",
            False,
            f"No se encontro el comando de firewall: {e}",
            simulacion=False,
        )


def aislar_host(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Aisla un host de la red cortando su conectividad."""
    host = alerta.host_objetivo or alerta.ip_origen
    simulacion = _en_simulacion(configuracion)
    notificar_usuario = parametros.get("notificar_usuario", False)

    if simulacion:
        mensaje = (
            f"[SIMULACION] Host {host} aislado de la red | "
            f"Notificar usuario: {notificar_usuario}"
        )
        logger.warning("[AISLAMIENTO SIMULADO] Aislando host: %s", host)
        return ResultadoAccion("aislar_host", True, mensaje, simulacion=True)

    mensaje = (
        f"No se aislo el host {host}: la integracion real de EDR no esta implementada"
    )
    logger.error(mensaje)
    return ResultadoAccion("aislar_host", False, mensaje, simulacion=False)


def deshabilitar_cuenta(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Deshabilita la cuenta de usuario comprometida en el directorio activo."""
    usuario = alerta.usuario_objetivo or "desconocido"
    simulacion = _en_simulacion(configuracion)
    razon = parametros.get("razon", "Aplicacion de politica de seguridad")

    if simulacion:
        mensaje = f"[SIMULACION] Cuenta '{usuario}' deshabilitada | Razon: {razon}"
        logger.warning("[IAM SIMULADO] Deshabilitando cuenta: %s", usuario)
        return ResultadoAccion("deshabilitar_cuenta", True, mensaje, simulacion=True)

    mensaje = (
        f"No se deshabilito la cuenta '{usuario}': "
        "la integracion real de IAM no esta implementada"
    )
    logger.error(mensaje)
    return ResultadoAccion("deshabilitar_cuenta", False, mensaje, simulacion=False)


# ------------------------------------------------------------------
# ACCIONES DE NOTIFICACION
# ------------------------------------------------------------------

def enviar_notificacion(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Envia una notificacion por email al equipo de seguridad."""
    simulacion = _en_simulacion(configuracion)
    asunto = parametros.get("asunto", f"[ALERTA] {alerta.tipo_alerta.value}")
    prioridad = parametros.get("prioridad", "media")
    cfg_email = configuracion.get("notificaciones", {}).get("email", {}) or {}
    destinatarios = cfg_email.get("destinatarios", ["soc@empresa.com"])

    cuerpo = _construir_cuerpo_email(alerta, prioridad)

    if simulacion:
        mensaje = f"[SIMULACION] EMAIL -> {destinatarios} | Asunto: {asunto}"
        logger.info("[EMAIL SIMULADO] %s", mensaje)
        return ResultadoAccion("enviar_notificacion", True, mensaje, simulacion=True)

    try:
        contrasena = os.environ.get("EMAIL_CONTRASENA", "")
        servidor_smtp = cfg_email.get("servidor_smtp", "smtp.gmail.com")
        puerto_smtp = cfg_email.get("puerto_smtp", 587)
        remitente = cfg_email.get("remitente")
        usar_tls = bool(cfg_email.get("usar_tls", True))
        timeout = _timeout(configuracion, "notificaciones", "email", "timeout_segundos")

        msg_obj = MIMEMultipart("alternative")
        msg_obj["Subject"] = asunto
        msg_obj["From"] = remitente
        msg_obj["To"] = ", ".join(destinatarios)
        msg_obj.attach(MIMEText(cuerpo, "plain"))

        with smtplib.SMTP(servidor_smtp, puerto_smtp, timeout=timeout) as servidor:
            if usar_tls:
                servidor.starttls()
            servidor.login(remitente, contrasena)
            servidor.sendmail(remitente, destinatarios, msg_obj.as_string())

        return ResultadoAccion(
            "enviar_notificacion",
            True,
            f"Email enviado a {destinatarios}",
            simulacion=False,
        )
    except (OSError, smtplib.SMTPException, TypeError, ValueError) as e:
        return ResultadoAccion(
            "enviar_notificacion",
            False,
            f"Error enviando email: {e}",
            simulacion=False,
        )


def _construir_cuerpo_email(alerta: Alerta, prioridad: str) -> str:
    return f"""
=== ALERTA DE RESPUESTA A INCIDENTES ===
ID Alerta  : {alerta.id_alerta}
Tipo       : {alerta.tipo_alerta.value.upper()}
Severidad  : {alerta.severidad.value.upper()}
Prioridad  : {prioridad.upper()}
Timestamp  : {alerta.timestamp.isoformat()} UTC
IP Origen  : {alerta.ip_origen}
Host       : {alerta.host_objetivo or 'N/A'} | Usuario: {alerta.usuario_objetivo or 'N/A'}

Detalles:
{json.dumps(alerta.detalles, indent=2, ensure_ascii=False)}

--- Generado automaticamente por IR Playbook Automator ---
"""


# ------------------------------------------------------------------
# ACCIONES DE TICKETING
# ------------------------------------------------------------------

PATRON_ACCOUNT_ID = re.compile(
    r"^(\d+:[0-9a-fA-F-]{36}|[0-9a-fA-F]{24}|qm:[0-9a-fA-F-]{36}:[0-9a-fA-F-]{36})$"
)


def _parece_account_id(valor: str) -> bool:
    return bool(valor) and bool(PATRON_ACCOUNT_ID.fullmatch(str(valor).strip()))


def _construir_assignee(asignado: str, cfg_jira: dict, parametros: dict) -> dict | None:
    """
    Jira Cloud exige assignee.accountId. Los playbooks usan nombres de equipo
    (equipo-soc), que no son account IDs: en ese caso se omite el assignee
    salvo que tickets.jira.account_id o parametros.account_id esten definidos.
    """
    account_id = parametros.get("account_id") or cfg_jira.get("account_id")
    usar_account_id = bool(cfg_jira.get("usar_account_id", True))
    if account_id:
        return {"accountId": str(account_id)}
    if usar_account_id:
        if _parece_account_id(asignado):
            return {"accountId": asignado}
        logger.warning(
            "Se omite assignee de Jira Cloud: %r no es un accountId. "
            "Configure tickets.jira.account_id para asignar el ticket.",
            asignado,
        )
        return None
    return {"name": asignado}


def crear_ticket(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Crea un ticket de incidente en el sistema de gestion (Jira o simulado)."""
    simulacion = _en_simulacion(configuracion)
    cfg_tickets = configuracion.get("tickets", {}) or {}
    modo_simulado = bool(cfg_tickets.get("modo_simulado", True))
    sistema = str(cfg_tickets.get("sistema", "simulado")).lower()
    titulo = parametros.get("titulo", f"Incidente de Seguridad - {alerta.tipo_alerta.value}")
    categoria = parametros.get("categoria", "seguridad")
    asignado = parametros.get("asignado", "equipo-soc")

    if simulacion or modo_simulado or sistema == "simulado":
        id_ticket = f"SOC-{int(ahora_utc().timestamp())}-{uuid4().hex[:8]}"
        mensaje = (
            f"[SIMULACION] Ticket creado: {id_ticket} "
            f"| '{titulo}' | Asignado: {asignado} | Categoria: {categoria}"
        )
        logger.info("[TICKET SIMULADO] %s", mensaje)
        return ResultadoAccion("crear_ticket", True, mensaje, simulacion=True)

    if sistema not in SISTEMAS_TICKET_SOPORTADOS:
        return ResultadoAccion(
            "crear_ticket",
            False,
            f"Sistema de tickets no soportado en modo real: {sistema}",
            simulacion=False,
        )

    try:
        cfg_jira = cfg_tickets.get("jira", {}) or {}
        url = f"{cfg_jira['url']}/rest/api/3/issue"
        auth = HTTPBasicAuth(os.environ["JIRA_USUARIO"], os.environ["JIRA_TOKEN_API"])
        timeout = _timeout(configuracion, "tickets", "jira", "timeout_segundos")
        payload = {
            "fields": {
                "project": {"key": cfg_jira.get("clave_proyecto", "SOC")},
                "summary": titulo,
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [
                                {
                                    "type": "text",
                                    "text": json.dumps(alerta.a_dict(), indent=2),
                                }
                            ],
                        }
                    ],
                },
                "issuetype": {"name": cfg_jira.get("tipo_incidencia", "Incidente")},
                "labels": [categoria, alerta.severidad.value],
            }
        }
        assignee = _construir_assignee(asignado, cfg_jira, parametros)
        if assignee:
            payload["fields"]["assignee"] = assignee
        respuesta = requests.post(
            url,
            json=payload,
            auth=auth,
            headers={"Content-Type": "application/json"},
            timeout=timeout,
        )
        respuesta.raise_for_status()
        clave_ticket = respuesta.json().get("key", "DESCONOCIDO")
        return ResultadoAccion(
            "crear_ticket",
            True,
            f"Ticket Jira creado: {clave_ticket}",
            simulacion=False,
        )
    except (KeyError, OSError, TypeError, ValueError, requests.RequestException) as e:
        return ResultadoAccion(
            "crear_ticket",
            False,
            f"Error creando ticket en Jira: {e}",
            simulacion=False,
        )


# ------------------------------------------------------------------
# ACCIONES DE EVIDENCIA
# ------------------------------------------------------------------

CAMPOS_ALERTA_BASE = {
    "id_alerta",
    "tipo_alerta",
    "ip_origen",
    "timestamp",
    "severidad",
    "usuario_objetivo",
    "host_objetivo",
}
ALIAS_CAMPOS_EVIDENCIA = {
    "nombre_proceso": ("proceso", "nombre_proceso"),
    "proceso": ("proceso", "nombre_proceso"),
    "cuenta_usuario": ("usuario_objetivo", "cuenta_usuario"),
    "usuario_objetivo": ("usuario_objetivo", "cuenta_usuario"),
    "nombre_archivo": ("nombre_archivo",),
    "hash_archivo": ("hash_archivo",),
}


def _buscar_campo_evidencia(alerta: Alerta, campo: str):
    datos = alerta.a_dict()
    detalles = alerta.detalles or {}
    candidatos = ALIAS_CAMPOS_EVIDENCIA.get(campo, (campo,))
    for nombre in candidatos:
        if nombre in CAMPOS_ALERTA_BASE and datos.get(nombre) is not None:
            return datos.get(nombre)
        if nombre in detalles:
            return detalles[nombre]
        if nombre == "detalles":
            return detalles
    if campo in CAMPOS_ALERTA_BASE:
        return datos.get(campo)
    return None


def _extraer_campos_evidencia(alerta: Alerta, campos_solicitados: list) -> dict:
    extraidos = {}
    for campo in campos_solicitados:
        extraidos[campo] = _buscar_campo_evidencia(alerta, campo)
    return extraidos


def registrar_evidencia(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Guarda la evidencia del incidente como archivo JSON para auditoria forense."""
    directorio = resolver_ruta(
        configuracion.get("general", {}).get("directorio_evidencia", "logs/evidencia")
    )
    directorio.mkdir(parents=True, exist_ok=True)

    campos_recolectados = parametros.get("recolectar", []) or []
    evidencia = {
        "id_alerta": alerta.id_alerta,
        "timestamp_recoleccion": ahora_utc().isoformat(),
        "campos_solicitados": campos_recolectados,
        "nota": "Evidencia recolectada automaticamente por IR Playbook Automator",
    }
    if campos_recolectados:
        evidencia["datos_recolectados"] = _extraer_campos_evidencia(
            alerta, campos_recolectados
        )
        evidencia["metadata_minima"] = {
            "tipo_alerta": alerta.tipo_alerta.value,
            "ip_origen": alerta.ip_origen,
            "severidad": alerta.severidad.value,
        }
    else:
        evidencia["datos_alerta"] = alerta.a_dict()

    try:
        id_seguro = sanitizar_id_alerta(alerta.id_alerta)
        nombre_archivo = f"{id_seguro}_{uuid4().hex[:8]}_evidencia.json"
        ruta_archivo = ruta_segura(directorio, nombre_archivo)
    except ValueError as e:
        return ResultadoAccion("registrar_evidencia", False, str(e), simulacion=False)

    with open(ruta_archivo, "w", encoding="utf-8") as f:
        json.dump(evidencia, f, indent=2, ensure_ascii=False)

    return ResultadoAccion(
        "registrar_evidencia",
        True,
        f"Evidencia guardada en {ruta_archivo}",
        simulacion=_en_simulacion(configuracion),
    )


# ------------------------------------------------------------------
# REGISTRO DE ACCIONES
# ------------------------------------------------------------------

REGISTRO_ACCIONES: dict[str, Callable] = {
    "bloquear_ip": bloquear_ip,
    "aislar_host": aislar_host,
    "deshabilitar_cuenta": deshabilitar_cuenta,
    "enviar_notificacion": enviar_notificacion,
    "crear_ticket": crear_ticket,
    "registrar_evidencia": registrar_evidencia,
}
