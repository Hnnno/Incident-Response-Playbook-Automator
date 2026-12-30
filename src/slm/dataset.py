"""
dataset.py - Generador reproducible de alertas SINTETICAS de ejemplo.

No usa telemetria real. Cada registro incluye un aviso explicito.
"""

from __future__ import annotations

import json
import random
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from slm.esquema import validar_salida
from slm.prompt import construir_ejemplo_entrenamiento
from slm.taxonomia import PLAYBOOK_POR_TIPO, TIPOS_INCIDENTE

AVISO_SINTETICO = (
    "DATOS SINTETICOS DE EJEMPLO: generados para entrenar/evaluar el SLM. "
    "No corresponden a incidentes, usuarios ni IPs reales."
)

SEMILLA_DEFAULT = 42
N_POR_TIPO_DEFAULT = 48
N_AMBIGUOS_DEFAULT = 40
PROPORCION_TRAIN = 0.70
PROPORCION_VAL = 0.15

# RFC 5737 + RFC 3849: rangos de documentacion, no enrutables.
IPS_DOCUMENTACION = (
    "203.0.113.",
    "198.51.100.",
    "192.0.2.",
)
HOSTS = (
    "srv-prod-01",
    "ws-finanzas-03",
    "vpn-gw-01",
    "db-servidor-02",
    "idp-01",
    "k8s-node-07",
    "mail-gw-02",
    "jump-admin-01",
)
USUARIOS = (
    "administrador",
    "jperez",
    "mgarcia",
    "svc-backup",
    "cloud-admin",
    "rrhh.lopez",
    "fin.nunez",
    "helpdesk",
)
PAISES = ("AR", "BR", "US", "NL", "RU", "CN", "DE", "UY")
REGIONES_CLOUD = ("us-east-1", "sa-east-1", "eu-west-1", "eastus", "southamerica-east1")


def generar_dataset(
    semilla: int = SEMILLA_DEFAULT,
    n_por_tipo: int = N_POR_TIPO_DEFAULT,
    n_ambiguos: int = N_AMBIGUOS_DEFAULT,
) -> list[dict[str, Any]]:
    """Genera el corpus completo (sin split) de forma determinista."""
    rng = random.Random(semilla)
    registros: list[dict[str, Any]] = []
    indice = 1
    tipos_con_ejemplos = [t for t in TIPOS_INCIDENTE if t != "desconocido"]
    tipos_con_ejemplos.append("desconocido")

    for tipo in tipos_con_ejemplos:
        for _ in range(n_por_tipo):
            registros.append(_ejemplo_claro(rng, indice, tipo))
            indice += 1

    for i in range(n_ambiguos):
        registros.append(_ejemplo_ambiguo(rng, indice, i))
        indice += 1

    rng.shuffle(registros)
    for i, registro in enumerate(registros, 1):
        registro["id"] = f"syn-{semilla}-{i:04d}"
    return registros


def partir_dataset(
    registros: list[dict[str, Any]],
    semilla: int = SEMILLA_DEFAULT,
) -> dict[str, list[dict[str, Any]]]:
    """Split estratificado train/val/test, reproducible."""
    rng = random.Random(semilla + 17)
    por_tipo: dict[str, list[dict[str, Any]]] = {}
    for registro in registros:
        por_tipo.setdefault(registro["objetivo"]["tipo"], []).append(registro)

    splits = {"train": [], "val": [], "test": []}
    for tipo in sorted(por_tipo):
        grupo = list(por_tipo[tipo])
        rng.shuffle(grupo)
        n = len(grupo)
        n_train = max(1, int(n * PROPORCION_TRAIN))
        n_val = max(1, int(n * PROPORCION_VAL))
        if n_train + n_val >= n:
            n_val = max(1, n - n_train - 1) if n >= 3 else 0
        n_test = n - n_train - n_val
        if n_test <= 0 and n >= 3:
            n_train -= 1
            n_test = 1
        splits["train"].extend(grupo[:n_train])
        splits["val"].extend(grupo[n_train : n_train + n_val])
        splits["test"].extend(grupo[n_train + n_val :])

    for filas in splits.values():
        rng.shuffle(filas)
    return splits


def guardar_dataset(
    directorio: str | Path,
    semilla: int = SEMILLA_DEFAULT,
    n_por_tipo: int = N_POR_TIPO_DEFAULT,
    n_ambiguos: int = N_AMBIGUOS_DEFAULT,
) -> dict[str, Path]:
    destino = Path(directorio)
    destino.mkdir(parents=True, exist_ok=True)
    registros = generar_dataset(semilla=semilla, n_por_tipo=n_por_tipo, n_ambiguos=n_ambiguos)
    splits = partir_dataset(registros, semilla=semilla)

    rutas = {}
    _escribir_jsonl(destino / "completo.jsonl", registros)
    rutas["completo"] = destino / "completo.jsonl"
    for nombre, filas in splits.items():
        ruta = destino / f"{nombre}.jsonl"
        _escribir_jsonl(ruta, filas)
        rutas[nombre] = ruta
        sft = destino / f"{nombre}_sft.jsonl"
        _escribir_jsonl(sft, [_a_sft(fila) for fila in filas])
        rutas[f"{nombre}_sft"] = sft

    meta = {
        "aviso": AVISO_SINTETICO,
        "sintetico": True,
        "semilla": semilla,
        "n_por_tipo": n_por_tipo,
        "n_ambiguos": n_ambiguos,
        "totales": {k: len(v) for k, v in splits.items()},
        "total": len(registros),
        "tipos": list(TIPOS_INCIDENTE),
    }
    ruta_meta = destino / "meta.json"
    ruta_meta.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    rutas["meta"] = ruta_meta

    aviso = destino / "AVISO_DATOS_SINTETICOS.txt"
    aviso.write_text(AVISO_SINTETICO + "\n", encoding="utf-8")
    rutas["aviso"] = aviso
    return rutas


def cargar_jsonl(ruta: str | Path) -> list[dict[str, Any]]:
    filas = []
    with open(ruta, encoding="utf-8") as fh:
        for linea in fh:
            linea = linea.strip()
            if linea:
                filas.append(json.loads(linea))
    return filas


def _a_sft(registro: dict[str, Any]) -> dict[str, Any]:
    alerta = dict(registro["alerta"])
    alerta["log_crudo"] = registro["log_crudo"]
    alerta["fuente_sensor"] = registro["fuente_sensor"]
    ejemplo = construir_ejemplo_entrenamiento(alerta, registro["objetivo"])
    ejemplo["id"] = registro["id"]
    ejemplo["sintetico"] = True
    ejemplo["aviso"] = AVISO_SINTETICO
    return ejemplo


def _escribir_jsonl(ruta: Path, filas: Iterable[dict[str, Any]]) -> None:
    with open(ruta, "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps(fila, ensure_ascii=False) + "\n" for fila in filas)


def _ip(rng: random.Random) -> str:
    return rng.choice(IPS_DOCUMENTACION) + str(rng.randint(2, 250))


def _ts(rng: random.Random) -> str:
    base = datetime(2024, 11, 15, 8, 0, tzinfo=timezone.utc)
    delta = timedelta(minutes=rng.randint(0, 60 * 24 * 20), seconds=rng.randint(0, 59))
    instante = base + delta
    modo = rng.choice(("iso", "epoch", "epoch_ms"))
    if modo == "iso":
        return instante.strftime("%Y-%m-%dT%H:%M:%SZ")
    if modo == "epoch":
        return str(int(instante.timestamp()))
    return str(int(instante.timestamp() * 1000))


def _base_alerta(rng: random.Random, tipo: str, severidad: str) -> dict[str, Any]:
    return {
        "tipo_alerta": tipo if rng.random() > 0.18 else rng.choice(
            [tipo, "desconocido", tipo.replace("_", "-")]
        ),
        "ip_origen": _ip(rng),
        "severidad": severidad if rng.random() > 0.22 else rng.choice(
            ["baja", "media", "alta", "critica"]
        ),
        "usuario_objetivo": rng.choice(USUARIOS),
        "host_objetivo": rng.choice(HOSTS),
        "timestamp": _ts(rng),
        "detalles": {},
    }


def _registro(
    indice: int,
    tipo: str,
    severidad: str,
    alerta: dict[str, Any],
    log_crudo: str,
    fuente: str,
    resumen: str,
    ambiguo: bool,
) -> dict[str, Any]:
    objetivo = validar_salida(
        {
            "tipo": tipo,
            "severidad": severidad,
            "resumen": resumen,
            "accion_recomendada": PLAYBOOK_POR_TIPO[tipo],
        }
    )
    return {
        "id": f"tmp-{indice:04d}",
        "sintetico": True,
        "aviso": AVISO_SINTETICO,
        "ambiguo": ambiguo,
        "fuente_sensor": fuente,
        "log_crudo": log_crudo,
        "alerta": alerta,
        "objetivo": objetivo,
    }


def _ejemplo_claro(rng: random.Random, indice: int, tipo: str) -> dict[str, Any]:
    constructores = {
        "fuerza_bruta": _claro_fuerza_bruta,
        "malware_detectado": _claro_malware,
        "escalada_privilegios": _claro_escalada,
        "exfiltracion_datos": _claro_exfil,
        "escaneo_puertos": _claro_escaneo,
        "phishing": _claro_phishing,
        "acceso_anomalo_cloud": _claro_cloud,
        "desconocido": _claro_desconocido,
    }
    return constructores[tipo](rng, indice)


def _claro_fuerza_bruta(rng: random.Random, indice: int) -> dict[str, Any]:
    intentos = rng.randint(12, 180)
    proto = rng.choice(("SSH", "RDP", "VPN", "OWA"))
    alerta = _base_alerta(rng, "fuerza_bruta", "alta")
    alerta["detalles"] = {
        "intentos_fallidos": intentos,
        "ventana_tiempo_segundos": rng.choice((30, 60, 120)),
        "protocolo": proto,
        "puerto": {"SSH": 22, "RDP": 3389, "VPN": 443, "OWA": 443}[proto],
    }
    log = (
        f"SIEM auth_fail src={alerta['ip_origen']} user={alerta['usuario_objetivo']} "
        f"dst={alerta['host_objetivo']} proto={proto} fails={intentos} "
        f"msg='Failed password / brute force suspected'"
    )
    resumen = (
        f"Fuerza bruta {proto} contra {alerta['usuario_objetivo']} en "
        f"{alerta['host_objetivo']}: {intentos} intentos fallidos desde {alerta['ip_origen']}."
    )
    return _registro(indice, "fuerza_bruta", "alta", alerta, log, "siem", resumen, False)


def _claro_malware(rng: random.Random, indice: int) -> dict[str, Any]:
    familia = rng.choice(("Trojan.GenericKD", "Ransom.Lockbit", "Stealer.Redline", "Worm.AutoRun"))
    archivo = rng.choice(("factura_urgente.exe", "update.scr", "nomina.docm", "vpn_setup.msi"))
    alerta = _base_alerta(rng, "malware_detectado", "critica")
    alerta["detalles"] = {
        "nombre_archivo": archivo,
        "hash_archivo": f"{rng.randrange(16**8):08x}" * 4,
        "motor_deteccion": rng.choice(("CrowdStrike", "Defender", "ClamAV", "SentinelOne")),
        "familia_malware": familia,
    }
    log = (
        f"EDR malware host={alerta['host_objetivo']} file={archivo} "
        f"family={familia} action=quarantine user={alerta['usuario_objetivo']}"
    )
    resumen = (
        f"Malware {familia} detectado en {alerta['host_objetivo']} "
        f"({archivo}); el EDR puso el archivo en cuarentena."
    )
    return _registro(indice, "malware_detectado", "critica", alerta, log, "edr", resumen, False)


def _claro_escalada(rng: random.Random, indice: int) -> dict[str, Any]:
    comando = rng.choice(
        ("chmod 777 /etc/passwd", "sudo -l", "mimikatz sekurlsa::logonpasswords", "usermod -aG sudo")
    )
    alerta = _base_alerta(rng, "escalada_privilegios", "critica")
    alerta["detalles"] = {
        "proceso": rng.choice(("sudo", "pkexec", "powershell.exe", "cmd.exe")),
        "proceso_padre": rng.choice(("bash", "explorer.exe", "python3")),
        "comando_intentado": comando,
    }
    log = (
        f"EDR privilege_escalation user={alerta['usuario_objetivo']} "
        f"host={alerta['host_objetivo']} cmd='{comando}'"
    )
    resumen = (
        f"Intento de escalada de privilegios de {alerta['usuario_objetivo']} en "
        f"{alerta['host_objetivo']} mediante `{comando}`."
    )
    return _registro(
        indice, "escalada_privilegios", "critica", alerta, log, "edr", resumen, False
    )


def _claro_exfil(rng: random.Random, indice: int) -> dict[str, Any]:
    bytes_tx = rng.choice((25_000_000, 80_000_000, 240_000_000, 1_200_000_000))
    proto = rng.choice(("HTTPS", "DNS", "SFTP", "MEGA"))
    alerta = _base_alerta(rng, "exfiltracion_datos", "critica")
    alerta["detalles"] = {
        "bytes_transferidos": bytes_tx,
        "pais_destino": rng.choice(PAISES),
        "protocolo": proto,
        "proceso": rng.choice(("rclone", "python3", "curl", "chrome.exe")),
    }
    mb = bytes_tx / 1_000_000
    log = (
        f"NDR exfiltration host={alerta['host_objetivo']} bytes={bytes_tx} "
        f"proto={proto} dst_ip={alerta['ip_origen']} country={alerta['detalles']['pais_destino']}"
    )
    resumen = (
        f"Posible exfiltracion de {mb:.0f} MB desde {alerta['host_objetivo']} "
        f"hacia {alerta['ip_origen']} por {proto}."
    )
    return _registro(indice, "exfiltracion_datos", "critica", alerta, log, "ndr", resumen, False)


def _claro_escaneo(rng: random.Random, indice: int) -> dict[str, Any]:
    puertos = rng.choice((64, 256, 1024, 4096))
    alerta = _base_alerta(rng, "escaneo_puertos", "media")
    alerta["detalles"] = {
        "puertos_escaneados": puertos,
        "duracion_segundos": rng.randint(8, 90),
        "tipo_escaneo": rng.choice(("SYN", "CONNECT", "UDP")),
    }
    log = (
        f"IDS port_scan src={alerta['ip_origen']} dst={alerta['host_objetivo']} "
        f"ports={puertos} type={alerta['detalles']['tipo_escaneo']} tool_hint=nmap"
    )
    resumen = (
        f"Escaneo de {puertos} puertos desde {alerta['ip_origen']} "
        f"contra {alerta['host_objetivo']}."
    )
    return _registro(indice, "escaneo_puertos", "media", alerta, log, "ids", resumen, False)


def _claro_phishing(rng: random.Random, indice: int) -> dict[str, Any]:
    asunto = rng.choice(
        (
            "URGENTE: actualizar nomina",
            "DocuSign: factura pendiente",
            "Reset de password corporativo",
            "Buzon lleno - verificar ahora",
        )
    )
    alerta = _base_alerta(rng, "phishing", "alta")
    alerta["detalles"] = {
        "asunto": asunto,
        "remitente": rng.choice(
            ("soporte@secure-login-check.example", "rrhh@nomina-update.example")
        ),
        "url": "https://login-micr0soft.example/owa",
        "adjunto": rng.choice((None, "factura.html", "nomina.iso")),
        "clic_usuario": rng.choice((True, False)),
    }
    log = (
        f"EMAIL phishing to={alerta['usuario_objetivo']} from={alerta['detalles']['remitente']} "
        f"subject='{asunto}' url={alerta['detalles']['url']}"
    )
    resumen = (
        f"Correo de phishing '{asunto}' dirigido a {alerta['usuario_objetivo']} "
        f"con enlace de recoleccion de credenciales."
    )
    severidad = "critica" if alerta["detalles"]["clic_usuario"] else "alta"
    return _registro(indice, "phishing", severidad, alerta, log, "email", resumen, False)


def _claro_cloud(rng: random.Random, indice: int) -> dict[str, Any]:
    evento = rng.choice(
        ("ConsoleLogin", "CreateAccessKey", "AttachUserPolicy", "AssumeRole", "DisableMFA")
    )
    alerta = _base_alerta(rng, "acceso_anomalo_cloud", "alta")
    alerta["detalles"] = {
        "evento": evento,
        "region": rng.choice(REGIONES_CLOUD),
        "proveedor": rng.choice(("aws", "azure", "gcp")),
        "mfa": rng.choice((False, False, True)),
        "impossible_travel": rng.choice((True, False)),
        "pais": rng.choice(PAISES),
    }
    log = (
        f"CLOUD {alerta['detalles']['proveedor']} event={evento} "
        f"user={alerta['usuario_objetivo']} ip={alerta['ip_origen']} "
        f"region={alerta['detalles']['region']} mfa={alerta['detalles']['mfa']} "
        f"impossible_travel={alerta['detalles']['impossible_travel']}"
    )
    resumen = (
        f"Acceso cloud/IAM anomalo: {evento} de {alerta['usuario_objetivo']} "
        f"desde {alerta['ip_origen']} en {alerta['detalles']['region']}."
    )
    severidad = "critica" if evento in {"CreateAccessKey", "DisableMFA"} else "alta"
    return _registro(
        indice, "acceso_anomalo_cloud", severidad, alerta, log, "cloud", resumen, False
    )


def _claro_desconocido(rng: random.Random, indice: int) -> dict[str, Any]:
    alerta = _base_alerta(rng, "desconocido", "baja")
    alerta["tipo_alerta"] = rng.choice(("desconocido", "heartbeat", "informational", ""))
    alerta["detalles"] = {
        "mensaje": rng.choice(
            (
                "backup nocturno completado",
                "usuario cambio de password en horario laboral",
                "reinicio programado del servicio",
                "healthcheck 200 OK",
            )
        )
    }
    log = (
        f"SIEM info host={alerta['host_objetivo']} user={alerta['usuario_objetivo']} "
        f"msg='{alerta['detalles']['mensaje']}'"
    )
    resumen = (
        f"Evento informativo en {alerta['host_objetivo']}: "
        f"{alerta['detalles']['mensaje']}. No hay indicadores claros de incidente."
    )
    return _registro(indice, "desconocido", "baja", alerta, log, "siem", resumen, False)


def _ejemplo_ambiguo(rng: random.Random, indice: int, variante: int) -> dict[str, Any]:
    casos = (
        _ambiguo_phishing_malware,
        _ambiguo_scan_vs_bruteforce,
        _ambiguo_cloud_vs_escalada,
        _ambiguo_backup_vs_exfil,
        _ambiguo_vpn_fail,
    )
    return casos[variante % len(casos)](rng, indice)


def _ambiguo_phishing_malware(rng: random.Random, indice: int) -> dict[str, Any]:
    """Adjunto de phishing que el EDR tambien marca como malware."""
    alerta = _base_alerta(rng, "desconocido", "alta")
    alerta["tipo_alerta"] = rng.choice(("desconocido", "phishing", "malware_detectado"))
    alerta["detalles"] = {
        "asunto": "Factura vencida - abrir adjunto",
        "nombre_archivo": "factura_urgente.docm",
        "familia_malware": "Trojan.Downloader",
        "url": "https://cdn-docs.example/factura",
        "motor_deteccion": "Defender",
    }
    # Etiqueta oro: si el EDR ya nombro familia, priorizamos malware.
    tipo = "malware_detectado"
    log = (
        f"EMAIL+EDR user={alerta['usuario_objetivo']} file=factura_urgente.docm "
        f"subject='Factura vencida' family=Trojan.Downloader quarantine=true"
    )
    resumen = (
        "Caso ambiguo phishing/malware: el correo trae un adjunto .docm que el EDR "
        f"clasifico como Trojan.Downloader en {alerta['host_objetivo']}. "
        "Se prioriza malware porque ya hay deteccion en el endpoint."
    )
    return _registro(indice, tipo, "critica", alerta, log, "edr", resumen, True)


def _ambiguo_scan_vs_bruteforce(rng: random.Random, indice: int) -> dict[str, Any]:
    alerta = _base_alerta(rng, "escaneo_puertos", "media")
    fails = rng.randint(3, 8)
    alerta["detalles"] = {
        "puertos_escaneados": rng.choice((22, 3, 5)),
        "intentos_fallidos": fails,
        "protocolo": "SSH",
        "tipo_escaneo": "SYN",
    }
    # Pocos puertos + fallos de auth: mas cerca de fuerza bruta temprana.
    tipo = "fuerza_bruta" if fails >= 5 else "escaneo_puertos"
    severidad = "alta" if tipo == "fuerza_bruta" else "media"
    log = (
        f"SIEM src={alerta['ip_origen']} dst={alerta['host_objetivo']} "
        f"syn_to_22=true ssh_fails={fails} ports_touched={alerta['detalles']['puertos_escaneados']}"
    )
    resumen = (
        f"Caso ambiguo: la IP {alerta['ip_origen']} toco pocos puertos y acumulo "
        f"{fails} fallos SSH contra {alerta['host_objetivo']}. "
        f"Se clasifica como {tipo}."
    )
    return _registro(indice, tipo, severidad, alerta, log, "siem", resumen, True)


def _ambiguo_cloud_vs_escalada(rng: random.Random, indice: int) -> dict[str, Any]:
    alerta = _base_alerta(rng, "acceso_anomalo_cloud", "alta")
    alerta["detalles"] = {
        "evento": "AttachUserPolicy",
        "politica": "AdministratorAccess",
        "proveedor": "aws",
        "region": rng.choice(REGIONES_CLOUD),
        "comando_intentado": "iam:AttachUserPolicy",
        "mfa": False,
    }
    tipo = "escalada_privilegios"
    log = (
        f"CLOUDTRAIL AttachUserPolicy user={alerta['usuario_objetivo']} "
        f"policy=AdministratorAccess mfa=false ip={alerta['ip_origen']}"
    )
    resumen = (
        "Caso ambiguo cloud/IAM vs escalada: se adjunto AdministratorAccess sin MFA. "
        "Se prioriza escalada_privilegios por el cambio efectivo de privilegios."
    )
    return _registro(indice, tipo, "critica", alerta, log, "cloud", resumen, True)


def _ambiguo_backup_vs_exfil(rng: random.Random, indice: int) -> dict[str, Any]:
    bytes_tx = rng.choice((12_000_000, 90_000_000))
    proceso = rng.choice(("rclone", "veeam", "robocopy"))
    alerta = _base_alerta(rng, "exfiltracion_datos", "media")
    alerta["usuario_objetivo"] = "svc-backup"
    alerta["detalles"] = {
        "bytes_transferidos": bytes_tx,
        "proceso": proceso,
        "protocolo": "HTTPS",
        "pais_destino": rng.choice(("AR", "US", "NL")),
        "ventana": "02:00-03:00 UTC",
    }
    if proceso in {"veeam", "robocopy"}:
        tipo = "desconocido"
        severidad = "baja"
        resumen = (
            f"Caso ambiguo: {proceso} transfirio {bytes_tx} bytes en ventana de backup. "
            "Sin destino raro ni proceso inusual, se deja como desconocido/benigno a confirmar."
        )
    else:
        tipo = "exfiltracion_datos"
        severidad = "critica"
        resumen = (
            f"Caso ambiguo backup vs exfil: rclone envio {bytes_tx} bytes desde "
            f"{alerta['host_objetivo']}. rclone no es el agente de backup habitual."
        )
    log = (
        f"NDR host={alerta['host_objetivo']} user=svc-backup proc={proceso} "
        f"bytes={bytes_tx} window=night proto=HTTPS"
    )
    return _registro(indice, tipo, severidad, alerta, log, "ndr", resumen, True)


def _ambiguo_vpn_fail(rng: random.Random, indice: int) -> dict[str, Any]:
    alerta = _base_alerta(rng, "fuerza_bruta", "media")
    fails = rng.randint(2, 6)
    alerta["detalles"] = {
        "intentos_fallidos": fails,
        "protocolo": "VPN",
        "pais": rng.choice(PAISES),
        "mfa": True,
        "exito_posterior": True,
    }
    tipo = "acceso_anomalo_cloud" if alerta["detalles"]["pais"] not in {"AR", "UY"} else "fuerza_bruta"
    severidad = "alta"
    log = (
        f"VPN user={alerta['usuario_objetivo']} src={alerta['ip_origen']} "
        f"fails={fails} mfa=ok success=true country={alerta['detalles']['pais']}"
    )
    resumen = (
        f"Caso ambiguo VPN: {fails} fallos y luego exito con MFA desde "
        f"{alerta['detalles']['pais']}. Se clasifica como {tipo}."
    )
    return _registro(indice, tipo, severidad, alerta, log, "vpn", resumen, True)
