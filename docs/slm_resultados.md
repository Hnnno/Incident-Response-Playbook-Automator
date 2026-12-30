# Resultados medidos del SLM

Todas las cifras de esta pagina se midieron en este entorno: CPU de 4 nucleos, sin GPU, dataset **sintetico** (`data/slm/`, semilla 42). No son metricas de un SOC real.

Hardware de la corrida: Linux x86_64, 4 vCPU, entrenamiento e inferencia en CPU.

## Eleccion del modelo

Se priorizo huella y CPU, pero el modelo tenia que ser **viable**: emitir (o dejar reparar) el JSON `tipo/severidad/resumen/accion_recomendada` en espanol.

| modelo | params (ficha) | smoke CPU | resultado observado |
|--------|----------------|-----------|---------------------|
| SmolLM2-135M-Instruct | 135M | LoRA r=4, 80 pasos, `max_length=768` | No viable: 0/8 JSON crudos validos; copiaba la alerta o repetia el prompt |
| SmolLM2-360M-Instruct | 360M | LoRA r=4, 80 pasos, `max_length=768` | Viable con reparacion: en 8 muestras, 6 resumenes salieron del modelo |
| Qwen2.5-0.5B-Instruct | 0.49B | smoke con `max_length=384` (truncado) | Emitio JSON de esquema, pero esa corrida no es comparable; no se reentreno con contexto 768 |

Default del repo: `HuggingFaceTB/SmolLM2-360M-Instruct` (Apache 2.0).

Un primer smoke con `max_length=384` truncaba todos los ejemplos (Qwen p50=512 tokens; SmolLM2-135M p50=602). Esos runs no se usan como resultado final.

## Entrenamiento real (tiny CPU)

Run tiny en CPU, `max_length=768`, LoRA `r=4`:

- modelo: `HuggingFaceTB/SmolLM2-360M-Instruct`
- `train_loss`: 1.7670
- `train_runtime`: 766.2 s
- `epoch`: 1.25
- `n_train`: 64
- `n_val`: 16

No hubo GPU, asi que no se midio QLoRA 4-bit.

## Evaluacion

Baseline sobre el split test completo (n=70):

| metrica | baseline |
|---------|----------|
| accuracy tipo | 0.9429 |
| macro-F1 tipo | 0.9434 |
| accuracy severidad | 0.7000 |
| macro-F1 severidad | 0.6973 |
| JSON valido | 1.0000 |
| ROUGE-L resumen | 0.3566 |
| cobertura palabras clave | 0.2680 |

SLM + reparacion sobre los primeros 16 ejemplos de test (la inferencia CPU con transformers es lenta; no se evaluaron los 70):

| metrica | baseline (n=16) | SLM (n=16) |
|---------|-----------------|------------|
| accuracy tipo | 0.9375 | 0.9375 |
| macro-F1 tipo | 0.9333 | 0.9333 |
| accuracy severidad | 0.6875 | 0.6875 |
| macro-F1 severidad | 0.5952 | 0.5952 |
| JSON valido final | 1.0000 | 1.0000 |
| JSON valido crudo | — | 0.1250 (medido con el parser tolerante; el script ahora exige JSON estricto) |
| ROUGE-L resumen | 0.3295 | 0.2937 |
| cobertura palabras clave | 0.2505 | 0.2366 |

Lectura honesta: en este smoke el SLM **no supera** al baseline. El JSON crudo casi nunca cumple el esquema (0.125); la reparacion y el fallback dejan la salida valida. El accuracy de tipo/severidad del SLM coincidio con el baseline en esos 16 casos. El ROUGE-L del SLM fue un poco menor.

## Huella medida

| medida | valor |
|--------|-------|
| parametros base | 361821120 |
| parametros con LoRA | 363992000 |
| parametros LoRA entrenables (r=4) | 2170880 |
| adaptador `adapter_model.safetensors` | 8.4 MB |
| directorio `output/slm-lora` (incluye tokenizer y checkpoints) | 68.98 MB |
| fusionado fp32 en disco | 1383.63 MB |
| fusionado fp16 en disco | 694 MB |
| GGUF F16 | 691.94 MB |
| GGUF Q4_K_M | 258.06 MB |
| RSS al cargar fp32+LoRA en transformers | 1790.5 MB (proceso; inicio 11.6 MB) |
| latencia transformers CPU, 6 alertas | media 32.012 s (min 30.801, max 33.340) |
| latencia baseline, 20 alertas | media 0.000029 s |
| llama.cpp Q4_K_M, 1 prompt corto, 80 tokens | 3.46 s incluyendo carga; RSS pico 738.5 MB; generacion 38.5 t/s |

No se midio:

- latencia GGUF con el mismo prompt largo del pipeline
- RAM de llama.cpp en un lote de alertas
- calidad del GGUF cuantizado frente al fp32
- QLoRA en GPU

El Q4_K_M de llama.cpp aviso fallback de cuantizacion en 192/290 tensores; el archivo igual quedo en 258 MB.

## Muestra de salida

Alerta sintetica `syn-42-0073` (malware). Salida reparada del SLM:

```json
{
  "tipo": "malware_detectado",
  "severidad": "critica",
  "resumen": "Malware detectada en el host jump-admin-01, el archivo nomina.docm es un malware Ransom.Lockbit.",
  "accion_recomendada": "Aislar el host, preservar el binario y el hash, y abrir incidente IR; seguir el playbook malware_detectado (T1204)."
}
```

El `accion_recomendada` corto del modelo (`Quarantina`) se reemplazo por el playbook canonico.
