# SLM local para clasificar alertas

Este modulo agrega un **modelo de lenguaje pequeno (SLM)** al IR Playbook Automator. Recibe una alerta ya parseada (o el dict crudo) y devuelve JSON validado con:

- `tipo` — taxonomia alineada con `TipoAlerta`
- `severidad` — `baja` | `media` | `alta` | `critica`
- `resumen` — 1 o 2 frases en espanol
- `accion_recomendada` — siguiente paso / playbook

> **Datos sinteticos.** El corpus de `data/slm/` es de ejemplo, generado con semilla. No hay telemetria real de un SOC.

## Problema

El parser normaliza timestamps, `tipo_alerta` y severidad, pero muchas fuentes SIEM/EDR/cloud entregan texto ruidoso, tipos incompletos o casos ambiguos (phishing con adjunto, backup vs exfiltracion, IAM vs escalada). Un analista necesita una etiqueta estable y un siguiente paso antes de disparar el playbook.

## Por que un modelo pequeno y local

- **Privacidad:** las alertas suelen incluir usuarios, hosts e IoCs. Un SLM on-prem evita mandarlas a una API externa.
- **Costo y huella:** el default es SmolLM2-360M-Instruct (Apache 2.0). En esta CPU el GGUF Q4_K_M midio 258 MB.
- **Latencia y disponibilidad:** el SOC puede clasificar aunque no haya salida a internet.
- **Fallback:** si no hay adaptador o la salida no valida, el baseline de reglas responde igual.

La alternativa cloud (un LLM grande por API) simplifica el prompting, pero saca datos sensibles del perimetro y suma costo por token.

## Taxonomia

Se conservan los tipos originales y se agregan dos que el portfolio ya mencionaba en playbooks de ejemplo:

| tipo | origen |
|------|--------|
| `fuerza_bruta` | existente |
| `malware_detectado` | existente |
| `escalada_privilegios` | existente |
| `exfiltracion_datos` | existente |
| `escaneo_puertos` | existente |
| `phishing` | nuevo |
| `acceso_anomalo_cloud` | nuevo |
| `desconocido` | existente |

## Dataset sintetico

`src/slm/dataset.py` genera alertas realistas (SIEM, EDR, NDR, email, CloudTrail) con IPs de documentacion RFC 5737. Cada registro trae `sintetico: true` y el aviso `DATOS SINTETICOS DE EJEMPLO`.

```bash
python scripts/generar_dataset_slm.py --semilla 42
```

Por defecto: 48 ejemplos claros por tipo + 40 ambiguos, split estratificado 70/15/15 (`train`/`val`/`test`). Tambien se escriben `*_sft.jsonl` en formato conversacional para el fine-tuning.

Casos ambiguos incluidos: phishing con adjunto marcado por EDR, pocos fallos SSH vs escaneo, `AttachUserPolicy` cloud vs escalada, backup nocturno vs `rclone`, VPN con MFA y pais inusual.

## Enfoque

1. **Baseline de reglas** (`src/slm/baseline.py`): palabras clave + tipo declarado. Comparacion y fallback.
2. **Fine-tuning LoRA/QLoRA** de `HuggingFaceTB/SmolLM2-360M-Instruct` con `transformers` + `peft` + `trl`. LoRA por defecto: `r=8` (smoke: `r=4`).
3. **Inferencia** con reparacion de JSON (markdown, comillas simples, alias `brute_force`/`critical`) y validacion de esquema. Si no valida, baseline.
4. **Hook** en `principal.py`: `--clasificar-slm`.

Se probo primero SmolLM2-135M por ser el mas chico. En el smoke CPU no fue viable: no emitio el esquema. SmolLM2-360M si produjo tipo y resumen tras reparacion, y es el default. Qwen2.5-0.5B-Instruct queda como alternativa si hace falta mejor espanol zero-shot.

## Resultados reales

Los numeros medidos (entrenamiento tiny en CPU, baseline, SLM en 16 ejemplos, disco, RAM y latencia) estan en [slm_resultados.md](slm_resultados.md). En ese smoke el SLM no supero al baseline.

## Como entrenar

### Dependencias opcionales

CI **no** instala esto:

```bash
pip install -r requirements.txt
pip install -r requirements-slm.txt
```

En Colab, instalar primero PyTorch con CUDA.

### Local / CPU (smoke)

```bash
python scripts/generar_dataset_slm.py
python scripts/entrenar_slm.py --tiny --cpu
```

`--tiny` baja ejemplos, longitud y pasos. Sirve para verificar que el script corre; no es el entrenamiento de calidad.

### Colab (GPU gratuita)

```python
# En una notebook T4
!git clone https://github.com/Hnnno/Incident-Response-Playbook-Automator.git
%cd Incident-Response-Playbook-Automator
!pip install -r requirements-slm.txt
!python scripts/generar_dataset_slm.py
!python scripts/entrenar_slm.py --config config/slm.yaml
!python scripts/evaluar_slm.py
```

Hiperparametros en `config/slm.yaml`: `modelo_base`, `epocas`, `learning_rate`, `lora_r`. QLoRA 4-bit se activa solo si hay CUDA y `bitsandbytes`.

## Como correr inferencia

```bash
# Baseline (sin descargar el modelo)
PYTHONPATH=src python -m slm --baseline --parsear --archivo alertas/alertas_muestra.json

# Pipeline existente + hook
python src/principal.py --archivo-alertas alertas/alertas_muestra.json --clasificar-slm --slm-modo baseline

# Si el parser dejo tipo desconocido, reclasificar para elegir playbook
python src/principal.py --clasificar-slm --slm-usar-tipo --archivo-alertas alertas/alertas_muestra.json
```

Desde codigo:

```python
from parser_alertas import ParserAlertas
from slm import analizar_desde_parser

alerta = ParserAlertas().desde_dict({...})
salida = analizar_desde_parser(alerta, modo="auto")
```

Evaluacion:

```bash
python scripts/evaluar_slm.py --solo-baseline
python scripts/evaluar_slm.py   # usa output/slm-lora si existe
```

Metricas: accuracy y macro-F1 de `tipo` y `severidad`, tasa de JSON valido, ROUGE-L del resumen y cobertura de palabras clave.

## Exportar a GGUF (opcional)

Ver [slm_export_gguf.md](slm_export_gguf.md). El enfoque replica el de [VeritasRAG](https://github.com/Hnnno/VeritasRAG): fusionar LoRA, convertir con llama.cpp y cuantizar a Q4_K_M para Ollama.

## Limitaciones

- El dataset es sintetico y plantillado: un modelo puede memorizar frases del generador y fallar con logs reales.
- SmolLM2 esta orientado a ingles: el espanol del resumen es irregular. El baseline sigue siendo el fallback sin dependencias.
- En el smoke medido, el JSON crudo del SLM fue valido solo en el 12.5% de 16 casos; la reparacion es obligatoria.
- El resumen no reemplaza el playbook YAML ni la evidencia forense.
- No hay datos reales etiquetados ni evaluacion en un SIEM de produccion.
- QLoRA/bitsandbytes requiere GPU NVIDIA; en CPU se usa LoRA denso y es lento.

## Proximos pasos

- Etiquetar un lote pequeno de alertas reales anonimizadas y medir degradacion vs sintetico.
- Anadir `desconocido` calibrado con umbral de confianza.
- Servir el GGUF con Ollama detras del mismo contrato JSON.
- Encadenar la salida SLM al motor solo cuando `tipo_alerta` sea `desconocido` (ya existe `--slm-usar-tipo`).
