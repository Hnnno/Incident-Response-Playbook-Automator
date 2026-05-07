"""
acciones/__init__.py - Registro central de todas las acciones de respuesta.
Cada funcion recibe la alerta y los parametros definidos en el playbook.
"""

import json
import logging
import smtplib
import subprocess
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path
from typing import Callable

from modelos_alerta import Alerta, ResultadoAccion

logger = logging.getLogger(__name__)


# ------------------------------------------------------------------
# ACCIONES DE FIREWALL
# ------------------------------------------------------------------

def bloquear_ip(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Bloquea una IP en el firewall. Soporta iptables y modo simulado."""
    ip = alerta.ip_origen
    duracion = parametros.get("duracion_minutos", 60)
    razon = parametros.get("razon", "Bloqueo automatico")
    simulacion = configuracion.get("general", {}).get("simulacion", True)
    sistema_fw = configuracion.get("firewall", {}).get("sistema", "simulado")

    if simulacion or sistema_fw == "simulado":
        mensaje = (
            f"[SIMULACION] iptables -I INPUT -s {ip} -j DROP "
            f"| Duracion: {duracion} min | Razon: {razon}"
        )
        logger.warning(f"[FIREWALL SIMULADO] Bloqueando IP {ip} por {duracion} minutos")
        return ResultadoAccion("bloquear_ip", True, mensaje, simulacion=simulacion)

    try:
        subprocess.run(
            ["sudo", "iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            check=True,
            capture_output=True,
            text=True,
        )
        return ResultadoAccion("bloquear_ip", True, f"IP {ip} bloqueada correctamente en iptables")
    except subprocess.CalledProcessError as e:
        return ResultadoAccion("bloquear_ip", False, f"Error ejecutando iptables: {e.stderr}")


def aislar_host(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Aisla un host de la red cortando su conectividad."""
    host = alerta.host_objetivo or alerta.ip_origen
    simulacion = configuracion.get("general", {}).get("simulacion", True)
    notificar_usuario = parametros.get("notificar_usuario", False)

    mensaje = f"[SIMULACION] Host {host} aislado de la red | Notificar usuario: {notificar_usuario}"
    logger.warning(f"[AISLAMIENTO SIMULADO] Aislando host: {host}")
    return ResultadoAccion("aislar_host", True, mensaje, simulacion=simulacion)


def deshabilitar_cuenta(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Deshabilita la cuenta de usuario comprometida en el directorio activo."""
    usuario = alerta.usuario_objetivo or "desconocido"
    simulacion = configuracion.get("general", {}).get("simulacion", True)
    razon = parametros.get("razon", "Aplicacion de politica de seguridad")

    mensaje = f"[SIMULACION] Cuenta '{usuario}' deshabilitada | Razon: {razon}"
    logger.warning(f"[IAM SIMULADO] Deshabilitando cuenta: {usuario}")
    return ResultadoAccion("deshabilitar_cuenta", True, mensaje, simulacion=simulacion)


# ------------------------------------------------------------------
# ACCIONES DE NOTIFICACION
# ------------------------------------------------------------------

def enviar_notificacion(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Envia una notificacion por email al equipo de seguridad."""
    simulacion = configuracion.get("general", {}).get("simulacion", True)
    asunto = parametros.get("asunto", f"[ALERTA] {alerta.tipo_alerta.value}")
    prioridad = parametros.get("prioridad", "media")
    cfg_email = configuracion.get("notificaciones", {}).get("email", {})
    destinatarios = cfg_email.get("destinatarios", ["soc@empresa.com"])

    cuerpo = _construir_cuerpo_email(alerta, prioridad)

    if simulacion:
        mensaje = f"[SIMULACION] EMAIL -> {destinatarios} | Asunto: {asunto}"
        logger.info(f"[EMAIL SIMULADO] {mensaje}")
        return ResultadoAccion("enviar_notificacion", True, mensaje, simulacion=True)

    try:
        import os

        contrasena = os.environ.get("EMAIL_CONTRASENA", "")
        servidor_smtp = cfg_email.get("servidor_smtp", "smtp.gmail.com")
        puerto_smtp = cfg_email.get("puerto_smtp", 587)
        remitente = cfg_email.get("remitente")

        msg_obj = MIMEMultipart("alternative")
        msg_obj["Subject"] = asunto
        msg_obj["From"] = remitente
        msg_obj["To"] = ", ".join(destinatarios)
        msg_obj.attach(MIMEText(cuerpo, "plain"))

        with smtplib.SMTP(servidor_smtp, puerto_smtp) as servidor:
            servidor.starttls()
            servidor.login(remitente, contrasena)
            servidor.sendmail(remitente, destinatarios, msg_obj.as_string())

        return ResultadoAccion("enviar_notificacion", True, f"Email enviado a {destinatarios}")
    except Exception as e:
        return ResultadoAccion("enviar_notificacion", False, f"Error enviando email: {e}")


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

def crear_ticket(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Crea un ticket de incidente en el sistema de gestion (Jira o simulado)."""
    simulacion = configuracion.get("general", {}).get("simulacion", True)
    modo_simulado = configuracion.get("tickets", {}).get("modo_simulado", True)
    titulo = parametros.get("titulo", f"Incidente de Seguridad - {alerta.tipo_alerta.value}")
    categoria = parametros.get("categoria", "seguridad")
    asignado = parametros.get("asignado", "equipo-soc")

    if simulacion or modo_simulado:
        id_ticket = f"SOC-{int(datetime.utcnow().timestamp())}"
        mensaje = (
            f"[SIMULACION] Ticket creado: {id_ticket} "
            f"| '{titulo}' | Asignado: {asignado} | Categoria: {categoria}"
        )
        logger.info(f"[TICKET SIMULADO] {mensaje}")
        return ResultadoAccion("crear_ticket", True, mensaje, simulacion=simulacion)

    try:
        import os
        import requests
        from requests.auth import HTTPBasicAuth

        cfg_jira = configuracion.get("tickets", {}).get("jira", {})
        url = f"{cfg_jira['url']}/rest/api/3/issue"
        auth = HTTPBasicAuth(os.environ["JIRA_USUARIO"], os.environ["JIRA_TOKEN_API"])
        payload = {
            "fields": {
                "project": {"key": cfg_jira.get("clave_proyecto", "SOC")},
                "summary": titulo,
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [{"type": "paragraph", "content": [
                        {"type": "text", "text": json.dumps(alerta.a_dict(), indent=2)}
                    ]}],
                },
                "issuetype": {"name": cfg_jira.get("tipo_incidencia", "Incidente")},
                "assignee": {"name": asignado},
                "labels": [categoria, alerta.severidad.value],
            }
        }
        respuesta = requests.post(
            url, json=payload, auth=auth,
            headers={"Content-Type": "application/json"}
        )
        respuesta.raise_for_status()
        clave_ticket = respuesta.json().get("key", "DESCONOCIDO")
        return ResultadoAccion("crear_ticket", True, f"Ticket Jira creado: {clave_ticket}")
    except Exception as e:
        return ResultadoAccion("crear_ticket", False, f"Error creando ticket en Jira: {e}")


# ------------------------------------------------------------------
# ACCIONES DE EVIDENCIA
# ------------------------------------------------------------------

def registrar_evidencia(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    """Guarda la evidencia del incidente como archivo JSON para auditoria forense."""
    directorio = Path(
        configuracion.get("general", {}).get("directorio_evidencia", "logs/evidencia")
    )
    directorio.mkdir(parents=True, exist_ok=True)

    campos_recolectados = parametros.get("recolectar", [])
    evidencia = {
        "id_alerta": alerta.id_alerta,
        "timestamp_recoleccion": datetime.utcnow().isoformat(),
        "campos_solicitados": campos_recolectados,
        "datos_alerta": alerta.a_dict(),
        "nota": "Evidencia recolectada automaticamente por IR Playbook Automator",
    }

    ruta_archivo = directorio / f"{alerta.id_alerta}_evidencia.json"
    with open(ruta_archivo, "w", encoding="utf-8") as f:
        json.dump(evidencia, f, indent=2, ensure_ascii=False)

    return ResultadoAccion(
        "registrar_evidencia", True, f"Evidencia guardada en {ruta_archivo}"
    )


# ------------------------------------------------------------------
# REGISTRO DE ACCIONES
# ------------------------------------------------------------------

REGISTRO_ACCIONES: dict[str, Callable] = {
    "bloquear_ip":          bloquear_ip,
    "aislar_host":          aislar_host,
    "deshabilitar_cuenta":  deshabilitar_cuenta,
    "enviar_notificacion":  enviar_notificacion,
    "crear_ticket":         crear_ticket,
    "registrar_evidencia":  registrar_evidencia,
}