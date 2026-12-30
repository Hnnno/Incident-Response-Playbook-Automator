"""Constantes del SLM liviano. El baseline no importa este modulo con deps pesadas."""

from __future__ import annotations

# SmolLM2-360M-Instruct: Apache 2.0. Es el mas chico que, tras LoRA, escribio
# resumenes y tipo en el smoke CPU. El 135M copio la alerta o regurgito el prompt.
MODELO_BASE_DEFAULT = "HuggingFaceTB/SmolLM2-360M-Instruct"
LORA_R_DEFAULT = 8
LORA_ALPHA_DEFAULT = 16
