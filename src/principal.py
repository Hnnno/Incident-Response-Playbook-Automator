"""
principal.py - Punto de entrada del IR Playbook Automator.

Uso:
  python src/principal.py
  python src/principal.py --archivo-alertas alertas/alertas_muestra.json
  python src/principal.py --config config/configuracion.yaml --playbooks config/playbooks.yaml
  python src/principal.py --sin-simulacion
"""

from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path
from uuid import uuid4

import yaml

from modelos_alerta import (
    RAIZ_REPO,
    ReporteEjecucion,
    ahora_utc,
    resolver_ruta,
    ruta_segura,
    sanitizar_id_alerta,
)
from motor_playbook import MotorPlaybook
from parser_alertas import ParserAlertas, obtener_alertas_muestra

RUTA_CONFIG_DEFAULT = RAIZ_REPO / "config" / "configuracion.yaml"
RUTA_PLAYBOOKS_DEFAULT = RAIZ_REPO / "config" / "playbooks.yaml"


def configurar_logging(directorio_logs: str, nivel: str = "INFO") -> logging.Logger:
    ruta_logs = resolver_ruta(directorio_logs)
    ruta_logs.mkdir(parents=True, exist_ok=True)
    archivo_log = ruta_segura(
        ruta_logs, f"ir_automator_{ahora_utc().strftime('%Y%m%d')}.log"
    )

    formato = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    logger = logging.getLogger("ir_automator")
    logger.handlers.clear()
    logger.setLevel(getattr(logging, nivel.upper(), logging.INFO))
    logger.propagate = False

    formatter = logging.Formatter(formato)
    archivo = logging.FileHandler(archivo_log, encoding="utf-8")
    archivo.setFormatter(formatter)
    consola = logging.StreamHandler(sys.stdout)
    consola.setFormatter(formatter)
    logger.addHandler(archivo)
    logger.addHandler(consola)

    logging.basicConfig(
        level=getattr(logging, nivel.upper(), logging.INFO),
        format=formato,
        handlers=[archivo, consola],
        force=True,
    )
    return logger


def guardar_reporte(reporte: ReporteEjecucion, directorio: str) -> Path:
    ruta = resolver_ruta(directorio)
    ruta.mkdir(parents=True, exist_ok=True)
    id_seguro = sanitizar_id_alerta(reporte.alerta.id_alerta)
    nombre_archivo = f"{id_seguro}_{uuid4().hex[:8]}_reporte.json"
    nombre_completo = ruta_segura(ruta, nombre_archivo)
    with open(nombre_completo, "w", encoding="utf-8") as f:
        json.dump(reporte.a_dict(), f, indent=2, ensure_ascii=False)
    return nombre_completo


def imprimir_resumen(reportes: list[ReporteEjecucion]):
    print("\n" + "=" * 65)
    print("  RESUMEN DE EJECUCION - IR PLAYBOOK AUTOMATOR")
    print("=" * 65)
    print(f"  Total alertas procesadas : {len(reportes)}")
    print(f"  Playbooks exitosos       : {sum(1 for r in reportes if r.todo_exitoso)}")
    print(f"  Playbooks con errores    : {sum(1 for r in reportes if not r.todo_exitoso)}")
    print("-" * 65)
    for r in reportes:
        if r.todo_exitoso:
            estado = "OK"
        else:
            estado = f"FALLO ({len(r.acciones_fallidas)} paso/s)"
        severidad = r.alerta.severidad.value.upper()
        tipo = r.alerta.tipo_alerta.value
        nombre = r.nombre_playbook[:28]
        print(f"  [{severidad:7}] {tipo:25} | {nombre:28} | {estado}")
    print("=" * 65 + "\n")


def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="IR Playbook Automator - Respuesta automatizada a incidentes de seguridad"
    )
    parser.add_argument(
        "--archivo-alertas",
        type=str,
        help="Ruta a un archivo JSON con alertas a procesar",
    )
    parser.add_argument(
        "--directorio-reportes",
        type=str,
        default="logs/reportes",
        help="Directorio donde se guardan los reportes JSON (default: logs/reportes)",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=str(RUTA_CONFIG_DEFAULT),
        help="Ruta al archivo de configuracion YAML (default: config/configuracion.yaml)",
    )
    parser.add_argument(
        "--playbooks",
        type=str,
        default=str(RUTA_PLAYBOOKS_DEFAULT),
        help="Ruta al archivo de playbooks YAML (default: config/playbooks.yaml)",
    )
    grupo_simulacion = parser.add_mutually_exclusive_group()
    grupo_simulacion.add_argument(
        "--sin-simulacion",
        action="store_true",
        help="Fuerza la ejecucion de acciones reales, ignorando general.simulacion",
    )
    grupo_simulacion.add_argument(
        "--simulacion",
        action="store_true",
        help="Fuerza el modo simulacion, ignorando general.simulacion",
    )
    parser.add_argument(
        "--clasificar-slm",
        action="store_true",
        help=(
            "Antes de cada playbook, clasifica la alerta con el SLM "
            "(o el baseline si no hay modelo) y emite JSON validado"
        ),
    )
    parser.add_argument(
        "--slm-modo",
        choices=("auto", "baseline", "modelo"),
        default="auto",
        help="Modo del clasificador cuando se pasa --clasificar-slm (default: auto)",
    )
    parser.add_argument(
        "--slm-usar-tipo",
        action="store_true",
        help=(
            "Si --clasificar-slm esta activo y el parser dejo tipo desconocido, "
            "usa el tipo predicho para elegir el playbook"
        ),
    )
    return parser


def cargar_configuracion(ruta_config: str | Path) -> dict:
    path = resolver_ruta(ruta_config)
    if not path.exists():
        raise FileNotFoundError(f"Archivo de configuracion no encontrado: {path}")
    try:
        with open(path, "r", encoding="utf-8") as f:
            configuracion = yaml.safe_load(f)
    except yaml.YAMLError as e:
        raise ValueError(f"YAML de configuracion malformado en {path}: {e}") from e
    if configuracion is None:
        raise ValueError(f"El archivo de configuracion {path} esta vacio")
    if not isinstance(configuracion, dict):
        raise TypeError("La configuracion YAML debe ser un diccionario")
    configuracion.setdefault("general", {})
    return configuracion


def _leer_alertas_crudas(ruta) -> list[dict]:
    path = resolver_ruta(ruta)
    with open(path, encoding="utf-8") as fh:
        datos = json.load(fh)
    if isinstance(datos, dict):
        return [datos]
    if isinstance(datos, list):
        return [item for item in datos if isinstance(item, dict)]
    return []


def _adjuntar_texto_crudo(alertas, crudos: list[dict], parser_alertas: ParserAlertas) -> None:
    """Conserva log_crudo/fuente_sensor, que ParserAlertas no copia al objeto Alerta."""
    indice = 0
    for crudo in crudos:
        if indice >= len(alertas):
            break
        try:
            parser_alertas.desde_dict(crudo)
        except (TypeError, ValueError):
            continue
        alertas[indice].log_crudo = crudo.get("log_crudo")
        alertas[indice].fuente_sensor = crudo.get("fuente_sensor")
        indice += 1


def _clasificar_con_slm(alerta, modo: str, log: logging.Logger) -> dict:
    """Hook del pipeline: importa slm de forma perezosa y nunca tumba la ejecucion."""
    try:
        from slm.inferencia import analizar_desde_parser
    except ImportError as exc:
        log.warning("No se pudo importar el modulo SLM: %s", exc)
        return {}
    try:
        analisis = analizar_desde_parser(alerta, modo=modo)
    except Exception as exc:  # noqa: BLE001 - el playbook debe seguir
        log.warning("Fallo la clasificacion SLM de %s: %s", alerta.id_alerta, exc)
        return {}
    log.info("SLM %s: %s", alerta.id_alerta, json.dumps(analisis, ensure_ascii=False))
    print(json.dumps({"id_alerta": alerta.id_alerta, "slm": analisis}, ensure_ascii=False))
    return analisis


def _aplicar_tipo_slm(alerta, analisis: dict, log: logging.Logger) -> None:
    from modelos_alerta import Severidad, TipoAlerta

    if not analisis:
        return
    if alerta.tipo_alerta != TipoAlerta.DESCONOCIDO:
        return
    tipo = analisis.get("tipo")
    try:
        alerta.tipo_alerta = TipoAlerta(tipo)
    except ValueError:
        log.warning("Tipo SLM no reconocido: %r", tipo)
        return
    severidad = analisis.get("severidad")
    try:
        alerta.severidad = Severidad(severidad)
    except ValueError:
        pass
    log.info(
        "Tipo desconocido reclasificado por SLM a %s / %s",
        alerta.tipo_alerta.value,
        alerta.severidad.value,
    )


def resolver_modo_simulacion(args: argparse.Namespace, configuracion: dict) -> bool:
    if args.sin_simulacion:
        return False
    if args.simulacion:
        return True
    return bool(configuracion.get("general", {}).get("simulacion", True))


def main(argv: list[str] | None = None) -> int:
    parser = construir_parser()
    args = parser.parse_args(argv)

    try:
        configuracion = cargar_configuracion(args.config)
    except (OSError, TypeError, ValueError) as e:
        print(f"Error cargando configuracion: {e}", file=sys.stderr)
        return 1

    modo_simulacion = resolver_modo_simulacion(args, configuracion)
    configuracion["general"]["simulacion"] = modo_simulacion

    if not modo_simulacion:
        print(
            "\nADVERTENCIA: Modo real activado. Las acciones se ejecutaran sobre el sistema.\n"
        )

    directorio_logs = configuracion.get("general", {}).get("directorio_logs", "logs/")
    nivel_log = configuracion.get("general", {}).get("nivel_log", "INFO")
    log = configurar_logging(directorio_logs, nivel_log)

    log.info("=" * 60)
    log.info("IR Playbook Automator - Iniciando")
    log.info("Modo: %s", "SIMULACION" if modo_simulacion else "REAL")
    log.info("=" * 60)

    parser_alertas = ParserAlertas()
    try:
        if args.archivo_alertas:
            ruta_alertas = resolver_ruta(args.archivo_alertas)
            alertas = list(parser_alertas.desde_archivo_json(ruta_alertas))
            log.info("Alertas cargadas desde archivo: %s", len(alertas))
            crudos = _leer_alertas_crudas(ruta_alertas)
        else:
            log.info("Usando alertas de muestra (no se especifico --archivo-alertas)")
            alertas = obtener_alertas_muestra()
            crudos = _leer_alertas_crudas(RAIZ_REPO / "alertas" / "alertas_muestra.json")
    except (OSError, TypeError, ValueError) as e:
        log.error("Error cargando alertas: %s", e)
        return 1

    if args.clasificar_slm:
        _adjuntar_texto_crudo(alertas, crudos, parser_alertas)

    ruta_playbooks = resolver_ruta(args.playbooks)
    try:
        motor = MotorPlaybook(ruta_playbooks, configuracion)
    except (OSError, TypeError, ValueError) as e:
        log.error("Error cargando playbooks: %s", e)
        return 1

    reportes = []
    for alerta in alertas:
        if args.clasificar_slm:
            analisis = _clasificar_con_slm(alerta, args.slm_modo, log)
            if args.slm_usar_tipo:
                _aplicar_tipo_slm(alerta, analisis, log)
        reporte = motor.ejecutar(alerta)
        reportes.append(reporte)
        try:
            ruta_guardada = guardar_reporte(reporte, args.directorio_reportes)
            log.info("Reporte guardado: %s", ruta_guardada)
        except (OSError, ValueError) as e:
            log.error("No se pudo guardar el reporte de %s: %s", alerta.id_alerta, e)

    imprimir_resumen(reportes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
