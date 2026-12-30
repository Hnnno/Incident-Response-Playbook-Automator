"""
cli.py - CLI de inferencia del SLM.

Uso:
  PYTHONPATH=src python -m slm --baseline --archivo alertas/alertas_muestra.json
  PYTHONPATH=src python src/slm/cli.py --json '{"tipo_alerta":"fuerza_bruta","ip_origen":"203.0.113.9"}'
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from modelos_alerta import resolver_ruta
from parser_alertas import ParserAlertas
from slm.inferencia import analizar_alerta, analizar_desde_parser


def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Clasifica una alerta y emite JSON validado (SLM o baseline)"
    )
    parser.add_argument("--json", type=str, help="Alerta en JSON (objeto o string)")
    parser.add_argument("--archivo", type=str, help="Archivo JSON con una alerta o una lista")
    parser.add_argument(
        "--modo",
        choices=("auto", "baseline", "modelo"),
        default="auto",
        help="auto usa el modelo si hay adaptador; si no, baseline",
    )
    parser.add_argument(
        "--baseline",
        action="store_true",
        help="Fuerza el clasificador de reglas (equivale a --modo baseline)",
    )
    parser.add_argument("--adaptador", type=str, default=None, help="Directorio del LoRA")
    parser.add_argument("--modelo-base", type=str, default=None)
    parser.add_argument(
        "--parsear",
        action="store_true",
        help="Pasa cada alerta por ParserAlertas antes de clasificar",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = construir_parser().parse_args(argv)
    modo = "baseline" if args.baseline else args.modo
    try:
        alertas = _cargar_alertas(args)
    except (OSError, TypeError, ValueError) as exc:
        print(f"Error cargando alertas: {exc}", file=sys.stderr)
        return 1

    resultados = []
    parser_alertas = ParserAlertas()
    for item in alertas:
        if args.parsear:
            parseada = parser_alertas.desde_dict(item)
            crudo = item if isinstance(item, dict) else {}
            salida = analizar_desde_parser(
                parseada,
                log_crudo=crudo.get("log_crudo"),
                fuente_sensor=crudo.get("fuente_sensor"),
                modo=modo,
                ruta_adaptador=args.adaptador,
                modelo_base=args.modelo_base,
            )
        else:
            salida = analizar_alerta(
                item,
                modo=modo,
                ruta_adaptador=args.adaptador,
                modelo_base=args.modelo_base,
            )
        resultados.append(salida)

    if len(resultados) == 1:
        print(json.dumps(resultados[0], ensure_ascii=False, indent=2))
    else:
        print(json.dumps(resultados, ensure_ascii=False, indent=2))
    return 0


def _cargar_alertas(args: argparse.Namespace) -> list:
    if args.json:
        datos = json.loads(args.json)
    elif args.archivo:
        ruta = resolver_ruta(args.archivo)
        datos = json.loads(Path(ruta).read_text(encoding="utf-8"))
    else:
        raise ValueError("Indicar --json o --archivo")

    if isinstance(datos, dict):
        return [datos]
    if isinstance(datos, list):
        return datos
    raise TypeError("El JSON debe ser un objeto o una lista de alertas")


if __name__ == "__main__":
    sys.exit(main())
