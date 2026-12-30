"""
metricas.py - Accuracy, macro-F1, validez JSON y calidad simple de resumen.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Sequence

from slm.taxonomia import PALABRAS_CLAVE_TIPO

PATRON_TOKEN = re.compile(r"[a-z0-9áéíóúñü]+", re.IGNORECASE)


def accuracy(y_true: Sequence[str], y_pred: Sequence[str]) -> float:
    if not y_true:
        return 0.0
    aciertos = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == b)
    return aciertos / len(y_true)


def macro_f1(y_true: Sequence[str], y_pred: Sequence[str]) -> float:
    etiquetas = sorted(set(y_true) | set(y_pred))
    if not etiquetas:
        return 0.0
    puntajes = []
    for etiqueta in etiquetas:
        tp = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == etiqueta and b == etiqueta)
        fp = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a != etiqueta and b == etiqueta)
        fn = sum(1 for a, b in zip(y_true, y_pred, strict=True) if a == etiqueta and b != etiqueta)
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        if precision + recall == 0:
            puntajes.append(0.0)
        else:
            puntajes.append(2 * precision * recall / (precision + recall))
    return sum(puntajes) / len(puntajes)


def tasa_validez(validos: Sequence[bool]) -> float:
    if not validos:
        return 0.0
    return sum(1 for v in validos if v) / len(validos)


def tokenizar(texto: str) -> list[str]:
    return PATRON_TOKEN.findall((texto or "").lower())


def rouge_l(referencia: str, hipotesis: str) -> float:
    """ROUGE-L F1 basado en LCS de tokens. Implementacion liviana, sin dependencias."""
    ref = tokenizar(referencia)
    hyp = tokenizar(hipotesis)
    if not ref and not hyp:
        return 1.0
    if not ref or not hyp:
        return 0.0
    lcs = _lcs(ref, hyp)
    precision = lcs / len(hyp)
    recall = lcs / len(ref)
    if precision + recall == 0:
        return 0.0
    return 2 * precision * recall / (precision + recall)


def cobertura_palabras_clave(tipo: str, resumen: str) -> float:
    claves = PALABRAS_CLAVE_TIPO.get(tipo, ())
    if not claves:
        # desconocido: alcanza con un resumen no vacio en espanol operativo
        return 1.0 if tokenizar(resumen) else 0.0
    texto = (resumen or "").lower()
    hits = sum(1 for clave in claves if clave in texto)
    # Tambien aceptar el propio nombre del tipo
    if tipo.replace("_", " ") in texto or tipo in texto:
        hits += 1
        total = len(claves) + 1
    else:
        total = len(claves)
    return hits / total if total else 0.0


def promedio(valores: Sequence[float]) -> float:
    if not valores:
        return 0.0
    return sum(valores) / len(valores)


def matriz_confusion(y_true: Sequence[str], y_pred: Sequence[str]) -> dict[str, dict[str, int]]:
    matriz: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for real, pred in zip(y_true, y_pred, strict=True):
        matriz[real][pred] += 1
    return {k: dict(v) for k, v in matriz.items()}


def _lcs(a: Sequence[str], b: Sequence[str]) -> int:
    if not a or not b:
        return 0
    prev = [0] * (len(b) + 1)
    for token_a in a:
        actual = [0]
        for j, token_b in enumerate(b, 1):
            if token_a == token_b:
                actual.append(prev[j - 1] + 1)
            else:
                actual.append(max(prev[j], actual[-1]))
        prev = actual
    return prev[-1]
