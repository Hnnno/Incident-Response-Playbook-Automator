"""
tests/test_slm.py - Dataset sintetico, esquema, baseline e integracion.
No descarga modelos: el SLM se mockea o se usa el baseline.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from modelos_alerta import TipoAlerta
from parser_alertas import ParserAlertas
from slm.baseline import clasificar_baseline
from slm.dataset import (
    AVISO_SINTETICO,
    generar_dataset,
    guardar_dataset,
    partir_dataset,
)
from slm.esquema import ErrorEsquema, es_salida_valida, validar_salida
from slm.inferencia import analizar_alerta, analizar_desde_parser
from slm.metricas import accuracy, macro_f1, rouge_l
from slm.reparar import parsear_y_reparar
from slm.taxonomia import TIPOS_INCIDENTE

RAIZ = Path(__file__).resolve().parent.parent


def test_generador_es_reproducible():
    a = generar_dataset(semilla=7, n_por_tipo=3, n_ambiguos=4)
    b = generar_dataset(semilla=7, n_por_tipo=3, n_ambiguos=4)
    c = generar_dataset(semilla=8, n_por_tipo=3, n_ambiguos=4)
    assert a == b
    assert a != c
    assert all(r["sintetico"] is True for r in a)
    assert all("SINTETICOS" in r["aviso"] for r in a)


def test_dataset_cubre_taxonomia_y_esquema():
    registros = generar_dataset(semilla=42, n_por_tipo=2, n_ambiguos=5)
    tipos = {r["objetivo"]["tipo"] for r in registros}
    assert set(TIPOS_INCIDENTE) <= tipos
    assert any(r["ambiguo"] for r in registros)
    for registro in registros:
        validar_salida(registro["objetivo"])
        assert registro["alerta"]["ip_origen"].startswith(("203.0.113.", "198.51.100.", "192.0.2."))
        assert "log_crudo" in registro


def test_split_train_val_test_sin_solapes():
    registros = generar_dataset(semilla=42, n_por_tipo=6, n_ambiguos=8)
    splits = partir_dataset(registros, semilla=42)
    ids = {nombre: {fila["id"] for fila in filas} for nombre, filas in splits.items()}
    assert ids["train"].isdisjoint(ids["val"])
    assert ids["train"].isdisjoint(ids["test"])
    assert ids["val"].isdisjoint(ids["test"])
    assert sum(len(v) for v in splits.values()) == len(registros)
    assert splits["train"] and splits["val"] and splits["test"]


def test_guardar_dataset_escribe_aviso(tmp_path):
    rutas = guardar_dataset(tmp_path, semilla=1, n_por_tipo=2, n_ambiguos=2)
    aviso = Path(rutas["aviso"]).read_text(encoding="utf-8")
    assert "SINTETICOS" in aviso
    meta = json.loads(Path(rutas["meta"]).read_text(encoding="utf-8"))
    assert meta["sintetico"] is True
    assert meta["semilla"] == 1
    linea = Path(rutas["train"]).read_text(encoding="utf-8").splitlines()[0]
    fila = json.loads(linea)
    assert fila["aviso"] == AVISO_SINTETICO


def test_validar_salida_acepta_json_canonico():
    datos = validar_salida(
        {
            "tipo": "fuerza_bruta",
            "severidad": "alta",
            "resumen": "Multiples fallos SSH contra el servidor de produccion.",
            "accion_recomendada": "Bloquear la IP origen y revisar la cuenta atacada.",
        }
    )
    assert datos["tipo"] == "fuerza_bruta"


@pytest.mark.parametrize(
    "datos",
    [
        {"tipo": "fuerza_bruta"},
        {
            "tipo": "no_existe",
            "severidad": "alta",
            "resumen": "Texto de resumen suficientemente largo.",
            "accion_recomendada": "Accion recomendada suficientemente larga.",
        },
        {
            "tipo": "phishing",
            "severidad": "extrema",
            "resumen": "Texto de resumen suficientemente largo.",
            "accion_recomendada": "Accion recomendada suficientemente larga.",
        },
        "no-soy-un-objeto",
    ],
)
def test_validar_salida_rechaza_invalidos(datos):
    with pytest.raises(ErrorEsquema):
        validar_salida(datos)
    assert es_salida_valida(datos) is False


def test_reparar_json_con_markdown_y_alias():
    crudo = """```json
    {'tipo': 'brute_force', 'severidad': 'high',
     'resumen': 'Fallos repetidos de autenticacion SSH en el host.',
     'accion': 'Bloquear la IP y revisar la cuenta comprometida.'}
    ```"""
    reparado = parsear_y_reparar(crudo)
    assert reparado["tipo"] == "fuerza_bruta"
    assert reparado["severidad"] == "alta"
    validar_salida(reparado)


def test_reparar_reemplaza_accion_que_es_solo_una_etiqueta():
    reparado = parsear_y_reparar(
        json.dumps(
            {
                "tipo": "malware_detectado",
                "severidad": "critica",
                "resumen": "El EDR puso en cuarentena un archivo sospechoso en el host.",
                "accion_recomendada": "escalada_privilegios",
            }
        )
    )
    assert reparado["tipo"] == "malware_detectado"
    assert "playbook" in reparado["accion_recomendada"]
    validar_salida(reparado)


def test_reparar_no_acepta_alerta_eco_como_clasificacion():
    respaldo = clasificar_baseline(
        {
            "tipo_alerta": "malware_detectado",
            "ip_origen": "198.51.100.20",
            "severidad": "critica",
            "host_objetivo": "ws-rrhh-01",
            "log_crudo": "EDR malware quarantine",
            "detalles": {"familia_malware": "Trojan"},
        }
    )
    eco = json.dumps(
        {
            "tipo_alerta": "fuerza_bruta",
            "ip_origen": "203.0.113.9",
            "severidad": "alta",
            "detalles": {"intentos_fallidos": 9},
        }
    )
    reparado = parsear_y_reparar(eco, respaldo=respaldo)
    assert reparado == respaldo
    assert reparado["tipo"] == "malware_detectado"

    parcial = parsear_y_reparar(
        json.dumps(
            {
                "tipo": "phishing",
                "ip_origen": "192.0.2.10",
                "accion": "Aislar el correo y resetear las credenciales del usuario.",
            }
        ),
        respaldo=respaldo,
    )
    assert parcial["tipo"] == "phishing"
    assert "correo" in parcial["accion_recomendada"]

    con_alias = parsear_y_reparar(
        json.dumps(
            {
                "tipo_alerta": "exfiltracion_datos",
                "severidad": "critica",
                "resumen": "Transferencia anomala de datos hacia un destino externo.",
                "accion_recomendada": "Cortar el canal de salida y preservar los logs de red.",
            }
        ),
        respaldo=respaldo,
    )
    assert con_alias["tipo"] == "exfiltracion_datos"


def test_json_estricto_no_cuenta_json_reparado():
    from slm.reparar import json_estricto_valido

    casi = "{'tipo': 'phishing', 'severidad': 'alta', 'resumen': 'Correo de phishing dirigido al usuario.', 'accion_recomendada': 'Aislar el correo y resetear credenciales.'}"
    assert json_estricto_valido(casi) is False
    bueno = json.dumps(
        {
            "tipo": "phishing",
            "severidad": "alta",
            "resumen": "Correo de phishing dirigido al usuario interno.",
            "accion_recomendada": "Aislar el correo y resetear credenciales.",
        }
    )
    assert json_estricto_valido(bueno) is True


def test_parser_conserva_log_crudo_para_el_baseline():
    from slm.inferencia import analizar_desde_parser

    parser = ParserAlertas()
    crudo = {
        "tipo_alerta": "desconocido",
        "ip_origen": "192.0.2.10",
        "host_objetivo": "mail-gw-02",
        "usuario_objetivo": "mgarcia",
        "log_crudo": "EMAIL phishing subject='DocuSign' credential harvest",
        "fuente_sensor": "email",
    }
    parseada = parser.desde_dict(crudo)
    salida = analizar_desde_parser(
        parseada,
        log_crudo=crudo["log_crudo"],
        fuente_sensor=crudo["fuente_sensor"],
        modo="baseline",
    )
    assert salida["tipo"] == "phishing"


def test_reparar_cae_a_respaldo_si_no_hay_json():
    respaldo = clasificar_baseline(
        {
            "tipo_alerta": "malware_detectado",
            "ip_origen": "198.51.100.20",
            "severidad": "critica",
            "host_objetivo": "ws-rrhh-01",
            "detalles": {"familia_malware": "Trojan.GenericKD"},
        }
    )
    reparado = parsear_y_reparar("el modelo no devolvio json", respaldo=respaldo)
    assert reparado == respaldo


def test_baseline_fuerza_bruta_y_phishing():
    fuerza = clasificar_baseline(
        {
            "tipo_alerta": "fuerza_bruta",
            "ip_origen": "203.0.113.50",
            "severidad": "alta",
            "usuario_objetivo": "administrador",
            "host_objetivo": "srv-prod-01",
            "detalles": {"intentos_fallidos": 47, "protocolo": "SSH"},
            "log_crudo": "Failed password brute force fails=47",
        }
    )
    assert fuerza["tipo"] == "fuerza_bruta"
    assert fuerza["severidad"] == "alta"

    phishing = clasificar_baseline(
        {
            "tipo_alerta": "desconocido",
            "ip_origen": "192.0.2.10",
            "host_objetivo": "mail-gw-02",
            "usuario_objetivo": "mgarcia",
            "log_crudo": "EMAIL phishing subject='DocuSign' credential harvest",
            "detalles": {"asunto": "DocuSign: factura pendiente"},
        }
    )
    assert phishing["tipo"] == "phishing"


def test_analizar_alerta_usa_baseline_si_no_hay_modelo(tmp_path):
    salida = analizar_alerta(
        {
            "tipo_alerta": "escaneo_puertos",
            "ip_origen": "198.51.100.88",
            "severidad": "media",
            "host_objetivo": "firewall-01",
            "detalles": {"puertos_escaneados": 1024, "tipo_escaneo": "SYN"},
        },
        modo="auto",
        ruta_adaptador=tmp_path / "sin-adaptador",
    )
    validar_salida(salida)
    assert salida["tipo"] == "escaneo_puertos"


def test_analizar_alerta_repara_salida_del_modelo_mock():
    def generador(_mensajes):
        return (
            "Claro, aqui va:\n"
            '{"tipo": "exfil", "severidad": "critical", '
            '"resumen": "Transferencia masiva de datos hacia un destino externo.", '
            '"accion_recomendada": "Cortar el canal de salida y preservar logs de red."}'
        )

    salida = analizar_alerta(
        {"tipo_alerta": "desconocido", "ip_origen": "203.0.113.42"},
        modo="modelo",
        generador=generador,
    )
    assert salida["tipo"] == "exfiltracion_datos"
    assert salida["severidad"] == "critica"


def test_analizar_alerta_fallback_si_el_modelo_rompe():
    def generador(_mensajes):
        raise RuntimeError("gpu ausente")

    salida = analizar_alerta(
        {
            "tipo_alerta": "malware_detectado",
            "ip_origen": "198.51.100.20",
            "severidad": "critica",
            "detalles": {"familia_malware": "Trojan"},
            "log_crudo": "EDR malware quarantine",
        },
        modo="modelo",
        generador=generador,
    )
    assert salida["tipo"] == "malware_detectado"


def test_integracion_parser_alertas_y_slm():
    parser = ParserAlertas()
    alerta = parser.desde_dict(
        {
            "tipo_alerta": "fuerza-bruta",
            "ip_origen": "203.0.113.9",
            "timestamp": 1700000000,
            "severidad": "alta",
            "usuario_objetivo": "root",
            "host_objetivo": "srv-prod-01",
            "detalles": {"intentos_fallidos": 30, "protocolo": "SSH"},
        }
    )
    salida = analizar_desde_parser(alerta, modo="baseline")
    validar_salida(salida)
    assert salida["tipo"] == "fuerza_bruta"
    assert alerta.tipo_alerta == TipoAlerta.FUERZA_BRUTA


def test_metricas_basicas():
    assert accuracy(["a", "b"], ["a", "a"]) == 0.5
    assert macro_f1(["a", "a", "b"], ["a", "b", "b"]) > 0
    assert rouge_l("bloqueo de ip origen", "bloqueo de ip origen") == 1.0


def test_cli_baseline_archivo_muestra(tmp_path, capsys):
    from slm.cli import main

    codigo = main(
        [
            "--baseline",
            "--parsear",
            "--archivo",
            str(RAIZ / "alertas" / "alertas_muestra.json"),
        ]
    )
    assert codigo == 0
    salida = json.loads(capsys.readouterr().out)
    assert isinstance(salida, list)
    assert len(salida) == 5
    for item in salida:
        validar_salida(item)


def test_principal_hook_clasificar_slm(tmp_path):
    import yaml

    from principal import main

    config = {
        "general": {
            "simulacion": True,
            "nivel_log": "INFO",
            "directorio_logs": str(tmp_path / "logs"),
            "directorio_evidencia": str(tmp_path / "evidencia"),
        },
        "notificaciones": {"email": {"destinatarios": ["soc@test.com"]}},
        "tickets": {"sistema": "simulado", "modo_simulado": True},
        "firewall": {
            "sistema": "simulado",
            "modo_simulado": True,
            "permitir_ips_privadas": False,
        },
    }
    ruta_config = tmp_path / "configuracion.yaml"
    ruta_config.write_text(yaml.dump(config), encoding="utf-8")
    codigo = main(
        [
            "--config",
            str(ruta_config),
            "--playbooks",
            str(RAIZ / "config" / "playbooks.yaml"),
            "--archivo-alertas",
            str(RAIZ / "alertas" / "alertas_muestra.json"),
            "--directorio-reportes",
            str(tmp_path / "reportes"),
            "--clasificar-slm",
            "--slm-modo",
            "baseline",
        ]
    )
    assert codigo == 0
    reportes = list((tmp_path / "reportes").glob("*_reporte.json"))
    assert len(reportes) == 5
