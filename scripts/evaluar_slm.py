"""Evalua baseline y, si hay adaptador, el SLM sobre el split de test."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ / "src"))

from slm.baseline import clasificar_baseline
from slm.constantes import MODELO_BASE_DEFAULT
from slm.dataset import cargar_jsonl
from slm.esquema import es_salida_valida
from slm.inferencia import analizar_alerta
from slm.metricas import (
    accuracy,
    cobertura_palabras_clave,
    macro_f1,
    promedio,
    rouge_l,
    tasa_validez,
)
from slm.reparar import extraer_json


def _entrada(registro: dict) -> dict:
    alerta = dict(registro["alerta"])
    alerta["log_crudo"] = registro.get("log_crudo")
    alerta["fuente_sensor"] = registro.get("fuente_sensor")
    return alerta


def evaluar_baseline(registros: list[dict]) -> dict:
    y_tipo, p_tipo, y_sev, p_sev = [], [], [], []
    rouge, cobertura, validos = [], [], []
    for registro in registros:
        pred = clasificar_baseline(_entrada(registro))
        oro = registro["objetivo"]
        y_tipo.append(oro["tipo"])
        p_tipo.append(pred["tipo"])
        y_sev.append(oro["severidad"])
        p_sev.append(pred["severidad"])
        rouge.append(rouge_l(oro["resumen"], pred["resumen"]))
        cobertura.append(cobertura_palabras_clave(oro["tipo"], pred["resumen"]))
        validos.append(es_salida_valida(pred))
    return _empaquetar("baseline", y_tipo, p_tipo, y_sev, p_sev, rouge, cobertura, validos)


def evaluar_modelo(registros: list[dict], adaptador: str, modelo_base: str | None) -> dict:
    y_tipo, p_tipo, y_sev, p_sev = [], [], [], []
    rouge, cobertura, validos_final, validos_crudos = [], [], [], []

    from slm.modelo import cargar_generador
    from slm.prompt import construir_mensajes

    generador = cargar_generador(
        modelo_base=modelo_base or MODELO_BASE_DEFAULT,
        ruta_adaptador=adaptador,
    )
    for registro in registros:
        entrada = _entrada(registro)
        mensajes = construir_mensajes(entrada)
        crudo = generador(mensajes)
        try:
            parsed = extraer_json(crudo)
            validos_crudos.append(es_salida_valida(parsed))
        except (ValueError, TypeError):
            validos_crudos.append(False)
        pred = analizar_alerta(
            entrada,
            modo="modelo",
            generador=generador,
        )
        oro = registro["objetivo"]
        y_tipo.append(oro["tipo"])
        p_tipo.append(pred["tipo"])
        y_sev.append(oro["severidad"])
        p_sev.append(pred["severidad"])
        rouge.append(rouge_l(oro["resumen"], pred["resumen"]))
        cobertura.append(cobertura_palabras_clave(oro["tipo"], pred["resumen"]))
        validos_final.append(es_salida_valida(pred))

    resultado = _empaquetar(
        "slm", y_tipo, p_tipo, y_sev, p_sev, rouge, cobertura, validos_final
    )
    resultado["json_valido_crudo"] = round(tasa_validez(validos_crudos), 4)
    return resultado


def _empaquetar(nombre, y_tipo, p_tipo, y_sev, p_sev, rouge, cobertura, validos) -> dict:
    return {
        "sistema": nombre,
        "n": len(y_tipo),
        "accuracy_tipo": round(accuracy(y_tipo, p_tipo), 4),
        "macro_f1_tipo": round(macro_f1(y_tipo, p_tipo), 4),
        "accuracy_severidad": round(accuracy(y_sev, p_sev), 4),
        "macro_f1_severidad": round(macro_f1(y_sev, p_sev), 4),
        "json_valido": round(tasa_validez(validos), 4),
        "rouge_l_resumen": round(promedio(rouge), 4),
        "cobertura_palabras_clave": round(promedio(cobertura), 4),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evalua baseline y SLM sobre test sintetico")
    parser.add_argument("--datos", default=str(RAIZ / "data" / "slm" / "test.jsonl"))
    parser.add_argument("--adaptador", default=str(RAIZ / "output" / "slm-lora"))
    parser.add_argument("--modelo-base", default=None)
    parser.add_argument("--salida", default=str(RAIZ / "output" / "slm-eval.json"))
    parser.add_argument("--solo-baseline", action="store_true")
    parser.add_argument("--limite", type=int, default=None)
    args = parser.parse_args(argv)

    ruta_datos = Path(args.datos)
    if not ruta_datos.exists():
        print(f"No existe {ruta_datos}. Generar con scripts/generar_dataset_slm.py", file=sys.stderr)
        return 1

    registros = cargar_jsonl(ruta_datos)
    if args.limite:
        registros = registros[: args.limite]

    informe = {
        "aviso": "Metricas sobre dataset SINTETICO de ejemplo. No son de un SOC real.",
        "split": str(ruta_datos),
        "n": len(registros),
        "baseline": evaluar_baseline(registros),
        "slm": None,
        "slm_omitido": None,
    }

    adaptador = Path(args.adaptador)
    if args.solo_baseline:
        informe["slm_omitido"] = "se pidio --solo-baseline"
    elif not adaptador.exists():
        informe["slm_omitido"] = f"no hay adaptador en {adaptador}"
    else:
        try:
            informe["slm"] = evaluar_modelo(registros, str(adaptador), args.modelo_base)
        except Exception as exc:  # noqa: BLE001
            informe["slm_omitido"] = f"no se pudo evaluar el SLM: {exc}"

    salida = Path(args.salida)
    salida.parent.mkdir(parents=True, exist_ok=True)
    salida.write_text(json.dumps(informe, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(informe, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
