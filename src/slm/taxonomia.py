"""
taxonomia.py - Tipos de incidente y severidades alineados con TipoAlerta.
"""

from __future__ import annotations

from modelos_alerta import Severidad, TipoAlerta

TIPOS_INCIDENTE: tuple[str, ...] = tuple(t.value for t in TipoAlerta)
SEVERIDADES: tuple[str, ...] = tuple(s.value for s in Severidad)

# Alias frecuentes en logs SIEM/EDR/cloud y en salidas imperfectas del modelo.
ALIAS_TIPO: dict[str, str] = {
    "fuerza_bruta": "fuerza_bruta",
    "fuerzabruta": "fuerza_bruta",
    "brute_force": "fuerza_bruta",
    "bruteforce": "fuerza_bruta",
    "password_spray": "fuerza_bruta",
    "malware": "malware_detectado",
    "malware_detectado": "malware_detectado",
    "ransomware": "malware_detectado",
    "trojan": "malware_detectado",
    "escalada_privilegios": "escalada_privilegios",
    "escalamiento_privilegios": "escalada_privilegios",
    "privilege_escalation": "escalada_privilegios",
    "privesc": "escalada_privilegios",
    "exfiltracion": "exfiltracion_datos",
    "exfiltracion_datos": "exfiltracion_datos",
    "data_exfiltration": "exfiltracion_datos",
    "exfil": "exfiltracion_datos",
    "escaneo_puertos": "escaneo_puertos",
    "port_scan": "escaneo_puertos",
    "portscan": "escaneo_puertos",
    "reconocimiento": "escaneo_puertos",
    "phishing": "phishing",
    "spearphishing": "phishing",
    "correo_malicioso": "phishing",
    "acceso_anomalo_cloud": "acceso_anomalo_cloud",
    "acceso_anomalo": "acceso_anomalo_cloud",
    "cloud_iam": "acceso_anomalo_cloud",
    "iam_anomalo": "acceso_anomalo_cloud",
    "impossible_travel": "acceso_anomalo_cloud",
    "desconocido": "desconocido",
    "unknown": "desconocido",
    "benigno": "desconocido",
}

ALIAS_SEVERIDAD: dict[str, str] = {
    "baja": "baja",
    "low": "baja",
    "info": "baja",
    "informativa": "baja",
    "media": "media",
    "medium": "media",
    "moderada": "media",
    "alta": "alta",
    "high": "alta",
    "critica": "critica",
    "crítica": "critica",
    "critical": "critica",
    "severe": "critica",
}

PLAYBOOK_POR_TIPO: dict[str, str] = {
    "fuerza_bruta": (
        "Bloquear la IP origen, revisar cuentas atacadas y aplicar MFA; "
        "seguir el playbook fuerza_bruta (T1110)."
    ),
    "malware_detectado": (
        "Aislar el host, preservar el binario y el hash, y abrir incidente IR; "
        "seguir el playbook malware_detectado (T1204)."
    ),
    "escalada_privilegios": (
        "Deshabilitar la cuenta, revocar sesiones y auditar sudo/IAM; "
        "seguir el playbook escalada_privilegios (T1068)."
    ),
    "exfiltracion_datos": (
        "Cortar el canal de salida, preservar logs de red y evaluar impacto; "
        "seguir el playbook exfiltracion_datos (T1048)."
    ),
    "escaneo_puertos": (
        "Bloquear temporalmente la IP, correlacionar con otros reconocimientos "
        "y vigilar el perimetro; seguir el playbook escaneo_puertos (T1046)."
    ),
    "phishing": (
        "Aislar el correo, resetear credenciales si hubo clic y buscar otros "
        "destinatarios; seguir el playbook phishing (T1566)."
    ),
    "acceso_anomalo_cloud": (
        "Revocar sesiones cloud, rotar claves IAM y revisar CloudTrail/Activity; "
        "seguir el playbook acceso_anomalo_cloud (T1078)."
    ),
    "desconocido": (
        "Triaje manual: enriquecer IoCs, correlacionar en el SIEM y no ejecutar "
        "contencion automatica hasta clasificar el incidente."
    ),
}

PALABRAS_CLAVE_TIPO: dict[str, tuple[str, ...]] = {
    "fuerza_bruta": (
        "fuerza bruta",
        "brute force",
        "failed password",
        "intentos fallidos",
        "login failed",
        "authentication failure",
        "password spray",
    ),
    "malware_detectado": (
        "malware",
        "trojan",
        "ransomware",
        "quarantine",
        "archivo sospechoso",
        "hash",
        "clamav",
        "yara",
    ),
    "escalada_privilegios": (
        "escalada",
        "privilege",
        "sudo",
        "chmod 777",
        "setuid",
        "token impersonation",
        "whoami /priv",
    ),
    "exfiltracion_datos": (
        "exfiltr",
        "bytes_transferidos",
        "large upload",
        "data leak",
        "rclone",
        "mega.nz",
        "transferencia anomala",
    ),
    "escaneo_puertos": (
        "escaneo",
        "port scan",
        "syn scan",
        "nmap",
        "puertos_escaneados",
        "reconnaissance",
    ),
    "phishing": (
        "phishing",
        "correo sospechoso",
        "enlace malicioso",
        "credential harvest",
        "asunto urgente",
        "invoice",
        "docusign falso",
    ),
    "acceso_anomalo_cloud": (
        "cloudtrail",
        "impossible travel",
        "iam",
        "consolelogin",
        "acceso anomalo",
        "root login",
        "accesskey",
        "azure ad",
        "okta",
    ),
}


def normalizar_clave(valor: object) -> str:
    if valor is None:
        return ""
    return "_".join(str(valor).strip().lower().replace("-", "_").split())


def resolver_tipo(valor: object) -> str | None:
    clave = normalizar_clave(valor)
    if not clave:
        return None
    if clave in TIPOS_INCIDENTE:
        return clave
    return ALIAS_TIPO.get(clave) or ALIAS_TIPO.get(clave.replace("_", ""))


def resolver_severidad(valor: object) -> str | None:
    if valor is None:
        return None
    clave = str(valor).strip().lower()
    if clave in SEVERIDADES:
        return clave
    return ALIAS_SEVERIDAD.get(clave)
