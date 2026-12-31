"""
Ajuste fino LoRA/QLoRA de un SLM instruct para clasificar alertas.

Ejemplos:
  python scripts/entrenar_slm.py --tiny
  python scripts/entrenar_slm.py --config config/slm.yaml
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from slm.carga import kwargs_dtype
from slm.dataset import cargar_jsonl, guardar_dataset


def cargar_config(ruta: Path) -> dict[str, Any]:
    import yaml

    with open(ruta, encoding="utf-8") as fh:
        datos = yaml.safe_load(fh) or {}
    if not isinstance(datos, dict):
        raise TypeError("config/slm.yaml debe ser un diccionario")
    return datos


def aplicar_tiny(cfg: dict[str, Any]) -> dict[str, Any]:
    tiny = dict(cfg.get("tiny") or {})
    fusion = dict(cfg)
    fusion.update({k: v for k, v in tiny.items() if k != "modelo_base" or v})
    if tiny.get("modelo_base"):
        fusion["modelo_base"] = tiny["modelo_base"]
    fusion["tiny_activo"] = True
    fusion["usar_qlora"] = False
    return fusion


def asegurar_datos(cfg: dict[str, Any]) -> Path:
    directorio = RAIZ / cfg.get("directorio_datos", "data/slm")
    train = directorio / "train_sft.jsonl"
    if not train.exists():
        print(f"No hay dataset en {directorio}; se genera uno sintetico.")
        guardar_dataset(directorio, semilla=int(cfg.get("semilla", 42)))
    return directorio


def construir_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Entrena el SLM de alertas con LoRA/QLoRA")
    parser.add_argument("--config", default=str(RAIZ / "config" / "slm.yaml"))
    parser.add_argument("--modelo", default=None, help="Pisa modelo_base del YAML")
    parser.add_argument("--epocas", type=float, default=None)
    parser.add_argument("--lr", type=float, default=None)
    parser.add_argument("--lora-r", type=int, default=None)
    parser.add_argument("--salida", default=None)
    parser.add_argument("--tiny", action="store_true", help="Modo CPU / smoke test")
    parser.add_argument("--max-steps", type=int, default=None)
    parser.add_argument("--cpu", action="store_true", help="Fuerza entrenamiento en CPU")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = construir_parser().parse_args(argv)
    cfg = cargar_config(Path(args.config))
    if args.tiny:
        cfg = aplicar_tiny(cfg)
    if args.modelo:
        cfg["modelo_base"] = args.modelo
    if args.epocas is not None:
        cfg["epocas"] = args.epocas
    if args.lr is not None:
        cfg["learning_rate"] = args.lr
    if args.lora_r is not None:
        cfg["lora_r"] = args.lora_r
        cfg["lora_alpha"] = args.lora_r * 2
    if args.salida:
        cfg["directorio_salida"] = args.salida
    if args.max_steps is not None:
        cfg["max_steps"] = args.max_steps
    if args.cpu:
        cfg["forzar_cpu"] = True

    try:
        import torch
        from datasets import Dataset
        from peft import LoraConfig, TaskType
        from transformers import AutoModelForCausalLM, AutoTokenizer
        from trl import SFTConfig, SFTTrainer
    except ImportError as exc:
        print(
            "Faltan dependencias SLM. Instalar con: pip install -r requirements-slm.txt\n"
            f"Detalle: {exc}",
            file=sys.stderr,
        )
        return 1

    directorio_datos = asegurar_datos(cfg)
    train_filas = cargar_jsonl(directorio_datos / "train_sft.jsonl")
    val_filas = cargar_jsonl(directorio_datos / "val_sft.jsonl")
    if cfg.get("max_ejemplos_train"):
        train_filas = train_filas[: int(cfg["max_ejemplos_train"])]
    if cfg.get("max_ejemplos_eval"):
        val_filas = val_filas[: int(cfg["max_ejemplos_eval"])]

    modelo_id = cfg["modelo_base"]
    salida = RAIZ / cfg.get("directorio_salida", "output/slm-lora")
    salida.mkdir(parents=True, exist_ok=True)

    usar_cuda = torch.cuda.is_available() and not cfg.get("forzar_cpu")
    usar_qlora = bool(cfg.get("usar_qlora")) and usar_cuda
    print(f"Modelo: {modelo_id}")
    print(f"CUDA: {usar_cuda} | QLoRA: {usar_qlora} | tiny: {bool(cfg.get('tiny_activo'))}")
    print(f"Train: {len(train_filas)} | Val: {len(val_filas)}")

    tokenizer = AutoTokenizer.from_pretrained(modelo_id, trust_remote_code=False)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    modelo_kwargs: dict[str, Any] = {"trust_remote_code": False}
    if usar_qlora:
        try:
            from transformers import BitsAndBytesConfig

            compute = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
            modelo_kwargs["quantization_config"] = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_use_double_quant=True,
                bnb_4bit_compute_dtype=compute,
            )
            modelo_kwargs["device_map"] = "auto"
        except Exception as exc:  # noqa: BLE001
            print(f"QLoRA no disponible ({exc}); se sigue con LoRA denso.")
            usar_qlora = False

    if not usar_qlora:
        dtype = torch.float32
        if usar_cuda:
            dtype = torch.bfloat16 if torch.cuda.is_bf16_supported() else torch.float16
        modelo_kwargs.update(kwargs_dtype(dtype))

    try:
        modelo = AutoModelForCausalLM.from_pretrained(modelo_id, **modelo_kwargs)
    except Exception as exc:
        if not usar_qlora:
            raise
        print(f"Carga QLoRA fallo ({exc}); se sigue con LoRA denso.")
        usar_qlora = False
        modelo_kwargs.pop("quantization_config", None)
        modelo_kwargs.pop("device_map", None)
        dtype = torch.bfloat16 if usar_cuda and torch.cuda.is_bf16_supported() else (
            torch.float16 if usar_cuda else torch.float32
        )
        modelo_kwargs.update(kwargs_dtype(dtype))
        modelo = AutoModelForCausalLM.from_pretrained(modelo_id, **modelo_kwargs)
    if not usar_cuda:
        modelo.to("cpu")

    lora = LoraConfig(
        r=int(cfg.get("lora_r", 16)),
        lora_alpha=int(cfg.get("lora_alpha", 32)),
        lora_dropout=float(cfg.get("lora_dropout", 0.05)),
        target_modules="all-linear",
        bias="none",
        task_type=TaskType.CAUSAL_LM,
    )

    sft_kwargs = _sft_config_kwargs(
        SFTConfig,
        {
            "output_dir": str(salida),
            "num_train_epochs": float(cfg.get("epocas", 3)),
            "learning_rate": float(cfg.get("learning_rate", 2e-4)),
            "per_device_train_batch_size": int(cfg.get("batch_size", 2)),
            "per_device_eval_batch_size": int(cfg.get("batch_size", 2)),
            "gradient_accumulation_steps": int(cfg.get("grad_accum", 8)),
            "logging_steps": 5,
            "save_strategy": "epoch",
            "eval_strategy": "epoch",
            "report_to": "none",
            "max_length": int(cfg.get("max_length", 768)),
            "packing": False,
            "seed": int(cfg.get("semilla", 42)),
            "fp16": bool(usar_cuda and not torch.cuda.is_bf16_supported()),
            "bf16": bool(usar_cuda and torch.cuda.is_bf16_supported()),
            "gradient_checkpointing": bool(usar_cuda),
            "max_steps": int(cfg["max_steps"]) if cfg.get("max_steps") else -1,
            "dataloader_pin_memory": bool(usar_cuda),
        },
    )
    args_sft = SFTConfig(**sft_kwargs)

    train_ds = Dataset.from_list([{"messages": fila["messages"]} for fila in train_filas])
    val_ds = Dataset.from_list([{"messages": fila["messages"]} for fila in val_filas])

    trainer_kwargs: dict[str, Any] = {
        "model": modelo,
        "args": args_sft,
        "train_dataset": train_ds,
        "eval_dataset": val_ds,
        "peft_config": lora,
    }
    firma = SFTTrainer.__init__.__code__.co_varnames
    if "processing_class" in firma:
        trainer_kwargs["processing_class"] = tokenizer
    else:
        trainer_kwargs["tokenizer"] = tokenizer

    trainer = SFTTrainer(**trainer_kwargs)
    resultado = trainer.train()
    trainer.save_model(str(salida))
    tokenizer.save_pretrained(str(salida))

    metricas = dict(resultado.metrics)
    metricas["modelo_base"] = modelo_id
    metricas["cuda"] = usar_cuda
    metricas["qlora"] = usar_qlora
    metricas["tiny"] = bool(cfg.get("tiny_activo"))
    metricas["n_train"] = len(train_filas)
    metricas["n_val"] = len(val_filas)
    ruta_metricas = salida / "metricas_entrenamiento.json"
    ruta_metricas.write_text(json.dumps(metricas, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(metricas, indent=2))
    print(f"Adaptadores guardados en {salida}")
    return 0


def _sft_config_kwargs(cls: type, deseado: dict[str, Any]) -> dict[str, Any]:
    campos = set(getattr(cls, "__dataclass_fields__", {}) or {})
    if not campos:
        return deseado
    adaptado = dict(deseado)
    if "eval_strategy" not in campos and "evaluation_strategy" in campos:
        adaptado["evaluation_strategy"] = adaptado.pop("eval_strategy")
    if "max_length" not in campos and "max_seq_length" in campos:
        adaptado["max_seq_length"] = adaptado.pop("max_length")
    if adaptado.get("max_steps") == -1:
        adaptado.pop("max_steps", None)
    return {k: v for k, v in adaptado.items() if k in campos}


if __name__ == "__main__":
    raise SystemExit(main())
