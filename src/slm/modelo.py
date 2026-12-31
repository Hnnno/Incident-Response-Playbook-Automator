"""
modelo.py - Carga perezosa de transformers/peft para inferencia local.

Este modulo solo se importa cuando hay un adaptador y las dependencias
opcionales. CI no lo necesita.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from slm.inferencia import GeneradorTexto


@lru_cache(maxsize=2)
def cargar_generador(
    modelo_base: str,
    ruta_adaptador: str | Path,
    max_new_tokens: int = 220,
) -> GeneradorTexto:
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    ruta = Path(ruta_adaptador)
    tokenizer = AutoTokenizer.from_pretrained(
        ruta if (ruta / "tokenizer_config.json").exists() else modelo_base,
        trust_remote_code=False,
    )
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    from slm.carga import kwargs_dtype

    dtype = torch.float16 if torch.cuda.is_available() else torch.float32
    modelo = AutoModelForCausalLM.from_pretrained(
        modelo_base,
        trust_remote_code=False,
        **kwargs_dtype(dtype),
    )
    modelo = PeftModel.from_pretrained(modelo, str(ruta))
    modelo.eval()
    if torch.cuda.is_available():
        modelo.to("cuda")

    def generar(mensajes: list[dict[str, str]]) -> str:
        prompt = tokenizer.apply_chat_template(
            mensajes,
            tokenize=False,
            add_generation_prompt=True,
        )
        entradas = tokenizer(prompt, return_tensors="pt")
        if torch.cuda.is_available():
            entradas = {k: v.to("cuda") for k, v in entradas.items()}
        with torch.no_grad():
            salida = modelo.generate(
                **entradas,
                max_new_tokens=max_new_tokens,
                do_sample=False,
                pad_token_id=tokenizer.pad_token_id,
            )
        generado = salida[0][entradas["input_ids"].shape[-1] :]
        return tokenizer.decode(generado, skip_special_tokens=True)

    return generar
