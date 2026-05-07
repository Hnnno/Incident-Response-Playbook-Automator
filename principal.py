"""
principal.py - Punto de entrada del IR Playbook Automator.

Uso:
  python principal.py                              # Ejecuta alertas de muestra
  python principal.py --archivo-alertas alertas.json
  python principal.py --directorio-reportes reportes/
  python principal.py --sin-simulacion             # Ejecuta acciones reales
"""

import argparse
import json
import logging
import sys
import yaml
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from parser_alertas import ParserAlertas, obtener_alertas_muestra
from motor_playbook import MotorPlaybook
from modelos_alerta import ReporteEjecucion


def configurar_logging(directorio_logs: str, nivel: str = "INFO") -> logging.Logger:
    ruta_logs = Path(directorio_logs)
    ruta_logs.mkdir(parents=True, exist_ok=True)
    archivo_log = ruta_logs / f"ir_automator_{datetime.utcnow().strftime('%Y%m%d')}.log"

    formato = "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    logging.basicConfig(
        level=getattr(logging, nivel.upper(), logging.INFO),
        format=formato,
        handlers=[
            logging.FileHandler(archivo_log, encoding="utf-8"),
            logging.StreamHandler(sys.stdout),
        ],
    )
    return logging.getLogger("ir_automator")


def guardar_reporte(reporte: ReporteEjecucion, directorio: str) -> Path:
    ruta = Path(directorio)
    ruta.mkdir(parents=True, exist_ok=True)
    nombre_archivo = ruta / f"{reporte.alerta.id_alerta}_reporte.json"
    with open(nombre_archivo, "w", encoding="utf-8") as f:
        json.dump(reporte.a_dict(), f, indent=2, ensure_ascii=False)
    return nombre_archivo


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


def main():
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
        "--sin-simulacion",
        action="store_true",
        help="Ejecuta las acciones reales en lugar de simularlas",
    )
    args = parser.parse_args()

    ruta_config = Path(__file__).parent.parent / "config" / "configuracion.yaml"
    with open(ruta_config, "r", encoding="utf-8") as f:
        configuracion = yaml.safe_load(f)

    if args.sin_simulacion:
        configuracion["general"]["simulacion"] = False
        print("\nADVERTENCIA: Modo real activado. Las acciones se ejecutaran sobre el sistema.\n")
    else:
        configuracion["general"]["simulacion"] = True

    directorio_logs = configuracion.get("general", {}).get("directorio_logs", "logs/")
    nivel_log = configuracion.get("general", {}).get("nivel_log", "INFO")
    log = configurar_logging(directorio_logs, nivel_log)

    log.info("=" * 60)
    log.info("IR Playbook Automator - Iniciando")
    log.info(f"Modo: {'REAL' if args.sin_simulacion else 'SIMULACION'}")
    log.info("=" * 60)

    parser_alertas = ParserAlertas()
    if args.archivo_alertas:
        alertas = list(parser_alertas.desde_archivo_json(args.archivo_alertas))
        log.info(f"Alertas cargadas desde archivo: {len(alertas)}")
    else:
        log.info("Usando alertas de muestra (no se especifico --archivo-alertas)")
        alertas = obtener_alertas_muestra()

    ruta_playbooks = Path(__file__).parent.parent / "config" / "playbooks.yaml"
    motor = MotorPlaybook(ruta_playbooks, configuracion)

    reportes = []
    for alerta in alertas:
        reporte = motor.ejecutar(alerta)
        reportes.append(reporte)
        ruta_guardada = guardar_reporte(reporte, args.directorio_reportes)
        log.info(f"Reporte guardado: {ruta_guardada}")

    imprimir_resumen(reportes)


if __name__ == "__main__":
    main()