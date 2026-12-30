"""Fusiona el adaptador LoRA con el modelo base (paso previo a GGUF)."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from slm.carga import kwargs_dtype, resolver_modelo_base


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fusiona LoRA + modelo base")
    parser.add_argument("--modelo-base", default=None)
    parser.add_argument("--adaptador", default=str(RAIZ / "output" / "slm-lora"))
    parser.add_argument("--salida", default=str(RAIZ / "output" / "slm-merged"))
    args = parser.parse_args(argv)
    modelo_base = resolver_modelo_base(args.adaptador, args.modelo_base)

    try:
        import torch
        from peft import PeftModel
        from transformers import AutoModelForCausalLM, AutoTokenizer
    except ImportError as exc:
        print(f"Instalar requirements-slm.txt. Detalle: {exc}", file=sys.stderr)
        return 1

    tokenizer = AutoTokenizer.from_pretrained(modelo_base, trust_remote_code=False)
    modelo = AutoModelForCausalLM.from_pretrained(
        modelo_base,
        trust_remote_code=False,
        **kwargs_dtype(torch.float16 if torch.cuda.is_available() else torch.float32),
    )
    modelo = PeftModel.from_pretrained(modelo, args.adaptador)
    fusionado = modelo.merge_and_unload()
    destino = Path(args.salida)
    destino.mkdir(parents=True, exist_ok=True)
    fusionado.save_pretrained(destino, safe_serialization=True)
    tokenizer.save_pretrained(destino)
    print(f"Modelo fusionado en {destino}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
