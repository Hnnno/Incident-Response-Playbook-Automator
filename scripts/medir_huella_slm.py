"""Mide huella real del SLM: disco, parametros, RAM y latencia CPU."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from slm.carga import kwargs_dtype, resolver_modelo_base
from slm.dataset import cargar_jsonl
from slm.inferencia import analizar_alerta, normalizar_entrada


def _bytes_directorio(ruta: Path) -> int:
    if not ruta.exists():
        return 0
    if ruta.is_file():
        return ruta.stat().st_size
    total = 0
    for dirpath, _, filenames in os.walk(ruta):
        for nombre in filenames:
            total += (Path(dirpath) / nombre).stat().st_size
    return total


def _rss_mb() -> float | None:
    """RSS en MB. En Linux usa /proc; en otros SO intenta resource."""
    status = Path("/proc/self/status")
    if status.exists():
        for linea in status.read_text(encoding="utf-8").splitlines():
            if linea.startswith("VmRSS:"):
                return int(linea.split()[1]) / 1024.0
        return None
    try:
        import resource

        uso = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    except (ImportError, AttributeError):
        return None
    # macOS informa bytes; Linux (si llegara aca) informa KiB.
    if sys.platform == "darwin":
        return uso / (1024.0 * 1024.0)
    return uso / 1024.0


def _mb(num_bytes: int) -> float:
    return round(num_bytes / (1024 * 1024), 2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mide huella y latencia del SLM en CPU")
    parser.add_argument("--modelo-base", default=None)
    parser.add_argument("--adaptador", default=str(RAIZ / "output" / "slm-lora"))
    parser.add_argument("--fusionado", default=str(RAIZ / "output" / "slm-merged"))
    parser.add_argument("--gguf-f16", default=str(RAIZ / "output" / "slm-f16.gguf"))
    parser.add_argument("--gguf-q4", default=str(RAIZ / "output" / "slm-q4_k_m.gguf"))
    parser.add_argument("--datos", default=str(RAIZ / "data" / "slm" / "test.jsonl"))
    parser.add_argument("--n-latencia", type=int, default=8)
    parser.add_argument("--salida", default=str(RAIZ / "output" / "slm-huella.json"))
    args = parser.parse_args(argv)
    modelo_base = resolver_modelo_base(args.adaptador, args.modelo_base)

    informe: dict = {
        "modelo_base": modelo_base,
        "dispositivo": "cpu",
        "parametros": None,
        "disco_mb": {
            "adaptador": _mb(_bytes_directorio(Path(args.adaptador))),
            "fusionado": _mb(_bytes_directorio(Path(args.fusionado))),
            "gguf_f16": _mb(_bytes_directorio(Path(args.gguf_f16))),
            "gguf_q4_k_m": _mb(_bytes_directorio(Path(args.gguf_q4))),
        },
        "ram_rss_mb": {},
        "latencia_s": {},
        "notas": [],
    }

    rss_inicio = _rss_mb()
    if rss_inicio is None:
        informe["notas"].append("RSS no disponible en este sistema; se omite RAM")
    else:
        informe["ram_rss_mb"]["proceso_inicio"] = round(rss_inicio, 1)

    adaptador = Path(args.adaptador)
    if not adaptador.exists():
        informe["notas"].append(f"no hay adaptador en {adaptador}; no se midio inferencia")
        _guardar(args.salida, informe)
        return 0

    try:
        import torch
        from peft import PeftModel
        from transformers import AutoModelForCausalLM, AutoTokenizer
    except ImportError as exc:
        informe["notas"].append(f"deps SLM ausentes: {exc}")
        _guardar(args.salida, informe)
        return 0

    tokenizer = AutoTokenizer.from_pretrained(modelo_base, trust_remote_code=False)
    modelo = AutoModelForCausalLM.from_pretrained(
        modelo_base, trust_remote_code=False, **kwargs_dtype(torch.float32)
    )
    n_base = sum(p.numel() for p in modelo.parameters())
    modelo = PeftModel.from_pretrained(modelo, str(adaptador))
    n_total = sum(p.numel() for p in modelo.parameters())
    n_lora = sum(p.numel() for n, p in modelo.named_parameters() if "lora_" in n)
    informe["parametros"] = {
        "base": int(n_base),
        "con_lora": int(n_total),
        "lora_entrenables": int(n_lora),
    }
    rss_cargado = _rss_mb()
    if rss_cargado is not None and rss_inicio is not None:
        informe["ram_rss_mb"]["tras_cargar_fp32_lora"] = round(rss_cargado, 1)
        informe["ram_rss_mb"]["delta_carga"] = round(rss_cargado - rss_inicio, 1)

    from slm.modelo import cargar_generador

    generador = cargar_generador(modelo_base, adaptador)
    registros = cargar_jsonl(args.datos)[: max(1, args.n_latencia)]
    # warmup
    entrada0 = normalizar_entrada(registros[0])
    analizar_alerta(entrada0, modo="modelo", generador=generador)

    tiempos = []
    for registro in registros:
        entrada = normalizar_entrada(registro)
        t0 = time.perf_counter()
        analizar_alerta(entrada, modo="modelo", generador=generador)
        tiempos.append(time.perf_counter() - t0)
    informe["latencia_s"] = {
        "n": len(tiempos),
        "media": round(sum(tiempos) / len(tiempos), 3),
        "min": round(min(tiempos), 3),
        "max": round(max(tiempos), 3),
        "p50": round(sorted(tiempos)[len(tiempos) // 2], 3),
    }
    rss_final = _rss_mb()
    if rss_final is not None:
        informe["ram_rss_mb"]["tras_inferencia"] = round(rss_final, 1)
    informe["tokenizer_vocab"] = int(getattr(tokenizer, "vocab_size", 0) or 0)

    if informe["disco_mb"]["gguf_q4_k_m"] == 0:
        informe["notas"].append("GGUF Q4_K_M no generado en esta corrida")
    if informe["disco_mb"]["gguf_f16"] == 0:
        informe["notas"].append("GGUF F16 no generado en esta corrida")

    _guardar(args.salida, informe)
    return 0


def _guardar(ruta: str, informe: dict) -> None:
    path = Path(ruta)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(informe, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(informe, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    raise SystemExit(main())
