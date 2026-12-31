# Exportar el SLM a GGUF (llama.cpp / Ollama)

Notas opcionales. El pipeline de este repo termina en adaptadores LoRA HuggingFace. Para servir el modelo en CPU con Ollama o llama.cpp se replica el enfoque de [Hnnno/VeritasRAG](https://github.com/Hnnno/VeritasRAG): fusionar, convertir, cuantizar.

## 1. Fusionar LoRA

```bash
pip install -r requirements-slm.txt
python scripts/fusionar_lora.py \
  --modelo-base HuggingFaceTB/SmolLM2-360M-Instruct \
  --adaptador output/slm-lora \
  --salida output/slm-merged
```

El resultado es un modelo HuggingFace completo. En la corrida de este repo, el fusionado fp16 de SmolLM2-360M midio 694 MB y el GGUF Q4_K_M 258 MB.

Tambien: `python scripts/exportar_gguf.py` (fusiona, convierte y cuantiza si llama.cpp compila).

## 2. Convertir a GGUF

Igual que `quantize_to_gguf.py` de VeritasRAG:

```bash
git clone https://github.com/ggml-org/llama.cpp.git
pip install -r llama.cpp/requirements/requirements-convert_hf_to_gguf.txt
python llama.cpp/convert_hf_to_gguf.py output/slm-merged \
  --outfile output/slm-f16.gguf --outtype f16
```

## 3. Cuantizar

```bash
cmake -B llama.cpp/build -DCMAKE_BUILD_TYPE=Release
cmake --build llama.cpp/build --target llama-quantize -j
./llama.cpp/build/bin/llama-quantize output/slm-f16.gguf output/slm-q4_k_m.gguf Q4_K_M
```

Q4_K_M es el compromiso habitual calidad/tamano. Q8_0 si sobra RAM.

## 4. Ollama

`Modelfile`:

```
FROM ./output/slm-q4_k_m.gguf
PARAMETER temperature 0.1
PARAMETER num_ctx 2048
SYSTEM """Eres un analista SOC. Respondes SOLO JSON con tipo, severidad, resumen y accion_recomendada."""
```

```bash
ollama create ir-slm -f Modelfile
ollama run ir-slm "Clasifica esta alerta: ..."
```

La inferencia de este repo (`src/slm`) sigue usando transformers+peft. Un backend Ollama se puede enchufar pasando un `generador` a `analizar_alerta` que llame a `http://localhost:11434/api/chat` y devuelva el texto; la reparacion y el esquema no cambian.

## 5. Contrato de salida

Aunque el runtime sea GGUF, la salida debe pasar por `parsear_y_reparar` + `validar_salida`. Un modelo cuantizado pequeno suele romper el JSON con mas frecuencia; el fallback baseline existe para eso.
