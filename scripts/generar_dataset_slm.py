"""Genera el dataset sintetico del SLM (train/val/test)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from slm.dataset import (
    N_AMBIGUOS_DEFAULT,
    N_POR_TIPO_DEFAULT,
    SEMILLA_DEFAULT,
    guardar_dataset,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Genera alertas SINTETICAS para el SLM")
    parser.add_argument("--salida", default=str(RAIZ / "data" / "slm"))
    parser.add_argument("--semilla", type=int, default=SEMILLA_DEFAULT)
    parser.add_argument("--n-por-tipo", type=int, default=N_POR_TIPO_DEFAULT)
    parser.add_argument("--n-ambiguos", type=int, default=N_AMBIGUOS_DEFAULT)
    args = parser.parse_args(argv)

    rutas = guardar_dataset(
        args.salida,
        semilla=args.semilla,
        n_por_tipo=args.n_por_tipo,
        n_ambiguos=args.n_ambiguos,
    )
    print("Dataset sintetico generado:")
    for nombre, ruta in rutas.items():
        print(f"  {nombre}: {ruta}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
