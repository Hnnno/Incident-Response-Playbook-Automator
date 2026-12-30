"""Fusiona LoRA y, si llama.cpp esta disponible, exporta GGUF F16 y Q4_K_M."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
LLAMA_DIR = RAIZ / "output" / "llama.cpp"


def run(cmd: list[str], cwd: Path | None = None) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, cwd=cwd, check=True)


def asegurar_llama_cpp() -> Path:
    if not LLAMA_DIR.exists():
        run(["git", "clone", "--depth", "1", "https://github.com/ggml-org/llama.cpp.git", str(LLAMA_DIR)])
    convert = LLAMA_DIR / "convert_hf_to_gguf.py"
    if not convert.exists():
        raise FileNotFoundError(f"No esta convert_hf_to_gguf.py en {LLAMA_DIR}")
    _instalar_deps_conversion()
    return convert


def _instalar_deps_conversion() -> None:
    """Instala gguf y el requirements de conversion sin reinstalar torch."""
    req = LLAMA_DIR / "requirements" / "requirements-convert_hf_to_gguf.txt"
    try:
        import gguf  # noqa: F401
    except ImportError:
        run([sys.executable, "-m", "pip", "install", "-q", "gguf"])
    if req.exists():
        run(
            [
                sys.executable,
                "-m",
                "pip",
                "install",
                "-q",
                "-r",
                str(req),
                "--upgrade-strategy",
                "only-if-needed",
            ]
        )


def compilar_quantize() -> Path:
    candidatos = [
        LLAMA_DIR / "build" / "bin" / "llama-quantize",
        LLAMA_DIR / "build" / "bin" / "quantize",
    ]
    for cand in candidatos:
        if cand.exists():
            return cand
    run(["cmake", "-B", "build", "-DCMAKE_BUILD_TYPE=Release"], cwd=LLAMA_DIR)
    run(["cmake", "--build", "build", "--target", "llama-quantize", "-j"], cwd=LLAMA_DIR)
    for cand in candidatos:
        if cand.exists():
            return cand
    raise FileNotFoundError("No se pudo compilar llama-quantize")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Exporta el SLM fusionado a GGUF Q4_K_M")
    parser.add_argument("--saltar-fusion", action="store_true")
    parser.add_argument("--modelo-base", default=None)
    args = parser.parse_args(argv)

    fusion = RAIZ / "scripts" / "fusionar_lora.py"
    if not args.saltar_fusion:
        cmd = [sys.executable, str(fusion)]
        if args.modelo_base:
            cmd.extend(["--modelo-base", args.modelo_base])
        run(cmd)

    merged = RAIZ / "output" / "slm-merged"
    if not merged.exists():
        print(f"No existe {merged}", file=sys.stderr)
        return 1

    try:
        convert = asegurar_llama_cpp()
    except Exception as exc:  # noqa: BLE001
        print(f"No se pudo preparar llama.cpp: {exc}", file=sys.stderr)
        return 1

    f16 = RAIZ / "output" / "slm-f16.gguf"
    q4 = RAIZ / "output" / "slm-q4_k_m.gguf"
    run(
        [
            sys.executable,
            str(convert),
            str(merged),
            "--outfile",
            str(f16),
            "--outtype",
            "f16",
        ]
    )
    try:
        quant = compilar_quantize()
        run([str(quant), str(f16), str(q4), "Q4_K_M"])
    except Exception as exc:  # noqa: BLE001
        print(f"Cuantizacion Q4_K_M no completada: {exc}", file=sys.stderr)
        return 1

    for ruta in (f16, q4):
        if ruta.exists():
            print(f"{ruta.name}: {ruta.stat().st_size / (1024 * 1024):.2f} MB")
    return 0


if __name__ == "__main__":
    if shutil.which("git") is None:
        print("git es necesario para clonar llama.cpp", file=sys.stderr)
        raise SystemExit(1)
    raise SystemExit(main())
