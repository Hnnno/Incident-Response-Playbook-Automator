"""
tests/test_playbook.py - Tests unitarios del IR Playbook Automator.
Ejecutar con: pytest tests/ -v
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import yaml

RAIZ_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ_REPO / "src"))

from acciones import (
    aislar_host,
    bloquear_ip,
    crear_ticket,
    deshabilitar_cuenta,
    enviar_notificacion,
    registrar_evidencia,
)
from modelos_alerta import RAIZ_REPO as RAIZ_MODELOS
from modelos_alerta import (
    Alerta,
    ReporteEjecucion,
    ResultadoAccion,
    Severidad,
    TipoAlerta,
    resolver_ruta,
    ruta_segura,
)
from motor_playbook import MotorPlaybook
from parser_alertas import ParserAlertas, obtener_alertas_muestra
from principal import RAIZ_REPO as RAIZ_PRINCIPAL
from principal import (
    RUTA_CONFIG_DEFAULT,
    RUTA_PLAYBOOKS_DEFAULT,
    construir_parser,
    guardar_reporte,
    main,
    resolver_modo_simulacion,
)

# ------------------------------------------------------------------
# FIXTURES
# ------------------------------------------------------------------

@pytest.fixture
def configuracion_simulada(tmp_path):
    return {
        "general": {
            "simulacion": True,
            "directorio_evidencia": str(tmp_path / "evidencia"),
            "directorio_logs": str(tmp_path / "logs"),
        },
        "notificaciones": {
            "email": {
                "servidor_smtp": "smtp.test.com",
                "puerto_smtp": 587,
                "remitente": "test@test.com",
                "destinatarios": ["soc@test.com"],
                "usar_tls": True,
                "timeout_segundos": 15,
            }
        },
        "tickets": {
            "sistema": "jira",
            "modo_simulado": True,
            "jira": {"timeout_segundos": 15, "usar_account_id": True},
        },
        "firewall": {
            "sistema": "simulado",
            "modo_simulado": True,
            "permitir_ips_privadas": False,
            "ips_protegidas": ["127.0.0.1", "::1"],
            "iptables": {"cadena": "INPUT", "requiere_sudo": True},
        },
    }


@pytest.fixture
def alerta_fuerza_bruta():
    return Alerta(
        tipo_alerta=TipoAlerta.FUERZA_BRUTA,
        ip_origen="203.0.113.10",
        severidad=Severidad.ALTA,
        usuario_objetivo="administrador",
        host_objetivo="servidor-prueba",
        detalles={"intentos_fallidos": 50, "protocolo": "SSH"},
    )


@pytest.fixture
def alerta_critica():
    return Alerta(
        tipo_alerta=TipoAlerta.MALWARE_DETECTADO,
        ip_origen="198.51.100.100",
        severidad=Severidad.CRITICA,
        host_objetivo="estacion-trabajo-01",
        usuario_objetivo="jlopez",
    )


@pytest.fixture
def ruta_playbooks():
    return RAIZ_REPO / "config" / "playbooks.yaml"


# ------------------------------------------------------------------
# TESTS DE MODELOS
# ------------------------------------------------------------------

class TestModelosAlerta:
    def test_generacion_id_alerta(self, alerta_fuerza_bruta):
        assert alerta_fuerza_bruta.id_alerta.startswith("FUERZA_BRUTA_")
        assert "203_0_113_10" in alerta_fuerza_bruta.id_alerta
        assert all(c.isalnum() or c in "_-" for c in alerta_fuerza_bruta.id_alerta)

    def test_ids_unicos_para_misma_alerta(self):
        primera = Alerta(tipo_alerta=TipoAlerta.FUERZA_BRUTA, ip_origen="203.0.113.10")
        segunda = Alerta(tipo_alerta=TipoAlerta.FUERZA_BRUTA, ip_origen="203.0.113.10")
        assert primera.id_alerta != segunda.id_alerta

    def test_alerta_a_dict(self, alerta_fuerza_bruta):
        d = alerta_fuerza_bruta.a_dict()
        assert d["tipo_alerta"] == "fuerza_bruta"
        assert d["ip_origen"] == "203.0.113.10"
        assert d["severidad"] == "alta"
        assert d["usuario_objetivo"] == "administrador"

    def test_timestamp_es_utc_aware(self, alerta_fuerza_bruta):
        assert alerta_fuerza_bruta.timestamp.tzinfo is not None
        assert alerta_fuerza_bruta.timestamp.utcoffset() == timedelta(0)

    def test_ip_invalida_rechazada(self):
        with pytest.raises(ValueError, match="ip_origen"):
            Alerta(tipo_alerta=TipoAlerta.FUERZA_BRUTA, ip_origen="../../etc/passwd")

    def test_resultado_accion_exitoso(self):
        resultado = ResultadoAccion("accion_prueba", True, "Todo correcto")
        assert resultado.exitoso is True

    def test_resultado_accion_fallido(self):
        resultado = ResultadoAccion("accion_prueba", False, "Ocurrio un error")
        assert resultado.exitoso is False

    def test_reporte_todo_exitoso(self, alerta_fuerza_bruta):
        reporte = ReporteEjecucion(
            alerta=alerta_fuerza_bruta,
            nombre_playbook="Playbook Prueba",
            mitre_ttp="T1110",
        )
        reporte.resultados = [
            ResultadoAccion("paso1", True, "OK"),
            ResultadoAccion("paso2", True, "OK"),
        ]
        assert reporte.todo_exitoso is True
        assert len(reporte.acciones_fallidas) == 0

    def test_reporte_con_fallos(self, alerta_fuerza_bruta):
        reporte = ReporteEjecucion(
            alerta=alerta_fuerza_bruta,
            nombre_playbook="Playbook Prueba",
            mitre_ttp="T1110",
        )
        reporte.resultados = [
            ResultadoAccion("paso1", True, "OK"),
            ResultadoAccion("paso2", False, "Error"),
        ]
        assert reporte.todo_exitoso is False
        assert len(reporte.acciones_fallidas) == 1

    def test_todo_exitoso_lista_vacia(self, alerta_fuerza_bruta):
        reporte = ReporteEjecucion(
            alerta=alerta_fuerza_bruta,
            nombre_playbook="Playbook Prueba",
            mitre_ttp="T1110",
        )
        assert reporte.resultados == []
        assert reporte.todo_exitoso is False


# ------------------------------------------------------------------
# TESTS DE RUTAS SEGURAS
# ------------------------------------------------------------------

class TestRutasSeguras:
    def test_ruta_segura_acepta_archivo_interno(self, tmp_path):
        ruta = ruta_segura(tmp_path, "evidencia.json")
        assert ruta.parent == tmp_path.resolve()

    def test_path_traversal_bloqueado(self, tmp_path):
        with pytest.raises(ValueError, match="fuera del directorio"):
            ruta_segura(tmp_path, "../secreto.json")

    def test_path_absoluto_bloqueado(self, tmp_path):
        with pytest.raises(ValueError, match="inseguro"):
            ruta_segura(tmp_path, "/etc/passwd")

    def test_evidencia_sanitiza_id_con_traversal(
        self, alerta_fuerza_bruta, configuracion_simulada, tmp_path
    ):
        configuracion_simulada["general"]["directorio_evidencia"] = str(tmp_path)
        alerta_fuerza_bruta.id_alerta = "../../fuera"
        resultado = registrar_evidencia(
            alerta_fuerza_bruta, {"recolectar": ["ip_origen"]}, configuracion_simulada
        )
        assert resultado.exitoso is True
        archivos = list(tmp_path.glob("*_evidencia.json"))
        assert len(archivos) == 1
        assert archivos[0].resolve().is_relative_to(tmp_path.resolve())
        assert ".." not in archivos[0].name

    def test_reporte_sanitiza_id_con_traversal(self, alerta_fuerza_bruta, tmp_path):
        reporte = ReporteEjecucion(
            alerta=alerta_fuerza_bruta,
            nombre_playbook="Prueba",
            mitre_ttp="T1110",
        )
        reporte.alerta.id_alerta = "../escape"
        ruta = guardar_reporte(reporte, str(tmp_path))
        assert ruta.resolve().is_relative_to(tmp_path.resolve())
        assert ".." not in ruta.name
        assert ruta.exists()


# ------------------------------------------------------------------
# TESTS DEL PARSER
# ------------------------------------------------------------------

class TestParserAlertas:
    def test_parseo_dict_valido(self):
        parser = ParserAlertas()
        datos = {
            "tipo_alerta": "fuerza_bruta",
            "ip_origen": "1.2.3.4",
            "severidad": "alta",
            "usuario_objetivo": "root",
        }
        alerta = parser.desde_dict(datos)
        assert alerta.tipo_alerta == TipoAlerta.FUERZA_BRUTA
        assert alerta.ip_origen == "1.2.3.4"
        assert alerta.severidad == Severidad.ALTA

    def test_tipo_desconocido(self):
        parser = ParserAlertas()
        datos = {"tipo_alerta": "tipo_inexistente", "ip_origen": "1.2.3.4"}
        alerta = parser.desde_dict(datos)
        assert alerta.tipo_alerta == TipoAlerta.DESCONOCIDO

    def test_alertas_muestra_no_vacias(self):
        alertas = obtener_alertas_muestra()
        assert len(alertas) > 0
        assert all(isinstance(a, Alerta) for a in alertas)

    def test_alertas_muestra_campos_requeridos(self):
        for alerta in obtener_alertas_muestra():
            assert alerta.ip_origen is not None
            assert alerta.tipo_alerta is not None
            assert alerta.severidad is not None

    def test_alertas_muestra_usan_rfc5737(self):
        redes_doc = ("203.0.113.", "198.51.100.", "192.0.2.")
        for alerta in obtener_alertas_muestra():
            assert alerta.ip_origen.startswith(redes_doc)

    def test_json_invalido_mensaje_claro(self, tmp_path):
        archivo = tmp_path / "roto.json"
        archivo.write_text("{esto no es json", encoding="utf-8")
        parser = ParserAlertas()
        with pytest.raises(ValueError, match="JSON invalido"):
            list(parser.desde_archivo_json(archivo))

    def test_json_string_invalido(self):
        parser = ParserAlertas()
        with pytest.raises(ValueError, match="JSON invalido"):
            parser.desde_json_string("{no-json")

    def test_items_no_dict_no_abortan_lote(self, tmp_path):
        archivo = tmp_path / "lote.json"
        archivo.write_text(
            json.dumps(
                [
                    "no-soy-un-dict",
                    42,
                    {
                        "tipo_alerta": "fuerza_bruta",
                        "ip_origen": "203.0.113.8",
                        "severidad": "alta",
                    },
                    {"tipo_alerta": "escaneo_puertos", "ip_origen": "ip-mala"},
                ]
            ),
            encoding="utf-8",
        )
        alertas = list(ParserAlertas().desde_archivo_json(archivo))
        assert len(alertas) == 1
        assert alertas[0].ip_origen == "203.0.113.8"

    def test_ip_invalida_en_parser(self):
        parser = ParserAlertas()
        with pytest.raises(ValueError, match="ip_origen"):
            parser.desde_dict({"tipo_alerta": "fuerza_bruta", "ip_origen": "999.1.1.1"})

    def test_severidad_desconocida_advierte(self, caplog):
        parser = ParserAlertas()
        with caplog.at_level("WARNING"):
            alerta = parser.desde_dict(
                {
                    "tipo_alerta": "fuerza_bruta",
                    "ip_origen": "203.0.113.9",
                    "severidad": "extrema",
                }
            )
        assert alerta.severidad == Severidad.MEDIA
        assert "Severidad desconocida" in caplog.text

    def test_timestamp_naive_se_normaliza_a_utc(self):
        parser = ParserAlertas()
        alerta = parser.desde_dict(
            {
                "tipo_alerta": "fuerza_bruta",
                "ip_origen": "203.0.113.9",
                "timestamp": "2024-11-15T14:32:00",
            }
        )
        assert alerta.timestamp.tzinfo is not None
        assert alerta.timestamp == datetime(2024, 11, 15, 14, 32, tzinfo=timezone.utc)

    def test_timestamp_con_offset_se_convierte_a_utc(self):
        parser = ParserAlertas()
        alerta = parser.desde_dict(
            {
                "tipo_alerta": "fuerza_bruta",
                "ip_origen": "203.0.113.9",
                "timestamp": "2024-11-15T16:32:00+02:00",
            }
        )
        assert alerta.timestamp == datetime(2024, 11, 15, 14, 32, tzinfo=timezone.utc)


# ------------------------------------------------------------------
# TESTS DE ACCIONES
# ------------------------------------------------------------------

class TestAcciones:
    def test_bloquear_ip_simulacion(self, alerta_fuerza_bruta, configuracion_simulada):
        resultado = bloquear_ip(
            alerta_fuerza_bruta, {"duracion_minutos": 30}, configuracion_simulada
        )
        assert resultado.exitoso is True
        assert resultado.simulacion is True
        assert "SIMULACION" in resultado.mensaje
        assert "expiracion externa" in resultado.mensaje

    def test_bloquear_ip_loopback_rechazada(self, configuracion_simulada):
        alerta = Alerta(tipo_alerta=TipoAlerta.FUERZA_BRUTA, ip_origen="127.0.0.1")
        resultado = bloquear_ip(alerta, {}, configuracion_simulada)
        assert resultado.exitoso is False
        assert "protegida" in resultado.mensaje

    def test_bloquear_ip_privada_rechazada(self, configuracion_simulada):
        alerta = Alerta(tipo_alerta=TipoAlerta.FUERZA_BRUTA, ip_origen="10.0.0.8")
        resultado = bloquear_ip(alerta, {}, configuracion_simulada)
        assert resultado.exitoso is False
        assert "privada" in resultado.mensaje

    def test_bloquear_ip_privada_permitida_si_se_habilita(self, configuracion_simulada):
        configuracion_simulada["firewall"]["permitir_ips_privadas"] = True
        alerta = Alerta(tipo_alerta=TipoAlerta.FUERZA_BRUTA, ip_origen="192.168.1.20")
        resultado = bloquear_ip(alerta, {}, configuracion_simulada)
        assert resultado.exitoso is True

    def test_bloquear_ip_cadena_insegura(self, alerta_fuerza_bruta, configuracion_simulada):
        configuracion_simulada["firewall"]["iptables"]["cadena"] = "INPUT; rm -rf /"
        resultado = bloquear_ip(alerta_fuerza_bruta, {}, configuracion_simulada)
        assert resultado.exitoso is False
        assert "cadena" in resultado.mensaje

    def test_enviar_notificacion_simulacion(self, alerta_fuerza_bruta, configuracion_simulada):
        resultado = enviar_notificacion(
            alerta_fuerza_bruta,
            {"asunto": "Alerta de Prueba", "prioridad": "alta"},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        assert resultado.simulacion is True

    def test_smtp_respeta_timeout_y_tls(self, alerta_fuerza_bruta, configuracion_simulada):
        configuracion_simulada["general"]["simulacion"] = False
        smtp_mock = MagicMock()
        smtp_mock.__enter__.return_value = smtp_mock
        smtp_mock.__exit__.return_value = False
        with patch("acciones.smtplib.SMTP", return_value=smtp_mock) as smtp_ctor:
            resultado = enviar_notificacion(
                alerta_fuerza_bruta, {"asunto": "x"}, configuracion_simulada
            )
        assert resultado.exitoso is True
        smtp_ctor.assert_called_once()
        assert smtp_ctor.call_args.kwargs.get("timeout") == 15 or smtp_ctor.call_args[1].get("timeout") == 15 or (
            len(smtp_ctor.call_args[0]) >= 3 and smtp_ctor.call_args[0][2] == 15
        )
        smtp_mock.starttls.assert_called_once()

    def test_smtp_omite_starttls_si_usar_tls_false(
        self, alerta_fuerza_bruta, configuracion_simulada
    ):
        configuracion_simulada["general"]["simulacion"] = False
        configuracion_simulada["notificaciones"]["email"]["usar_tls"] = False
        smtp_mock = MagicMock()
        smtp_mock.__enter__.return_value = smtp_mock
        smtp_mock.__exit__.return_value = False
        with patch("acciones.smtplib.SMTP", return_value=smtp_mock):
            resultado = enviar_notificacion(
                alerta_fuerza_bruta, {"asunto": "x"}, configuracion_simulada
            )
        assert resultado.exitoso is True
        smtp_mock.starttls.assert_not_called()

    def test_crear_ticket_simulado(self, alerta_critica, configuracion_simulada):
        resultado = crear_ticket(
            alerta_critica,
            {"titulo": "Ticket de Prueba", "categoria": "malware", "asignado": "soc"},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        assert "SOC-" in resultado.mensaje

    def test_tickets_simulados_tienen_sufijo_unico(self, alerta_critica, configuracion_simulada):
        primero = crear_ticket(alerta_critica, {"titulo": "A"}, configuracion_simulada)
        segundo = crear_ticket(alerta_critica, {"titulo": "B"}, configuracion_simulada)
        assert primero.mensaje != segundo.mensaje

    def test_ticket_sistema_no_soportado(self, alerta_critica, configuracion_simulada):
        configuracion_simulada["general"]["simulacion"] = False
        configuracion_simulada["tickets"]["modo_simulado"] = False
        configuracion_simulada["tickets"]["sistema"] = "servicenow"
        resultado = crear_ticket(alerta_critica, {"titulo": "X"}, configuracion_simulada)
        assert resultado.exitoso is False
        assert "no soportado" in resultado.mensaje

    def test_jira_usa_timeout_y_account_id(self, alerta_critica, configuracion_simulada):
        configuracion_simulada["general"]["simulacion"] = False
        configuracion_simulada["tickets"]["modo_simulado"] = False
        configuracion_simulada["tickets"]["sistema"] = "jira"
        configuracion_simulada["tickets"]["jira"].update(
            {
                "url": "https://example.atlassian.net",
                "clave_proyecto": "SOC",
                "tipo_incidencia": "Incidente",
                "usar_account_id": True,
            }
        )
        respuesta = MagicMock()
        respuesta.json.return_value = {"key": "SOC-1"}
        respuesta.raise_for_status.return_value = None
        with (
            patch.dict("os.environ", {"JIRA_USUARIO": "u", "JIRA_TOKEN_API": "t"}),
            patch("acciones.requests.post", return_value=respuesta) as post,
        ):
            resultado = crear_ticket(
                alerta_critica,
                {
                    "titulo": "X",
                    "asignado": "equipo-soc",
                    "account_id": "557058:12345678-1234-1234-1234-1234567890ab",
                },
                configuracion_simulada,
            )
        assert resultado.exitoso is True
        assert post.call_args.kwargs["timeout"] == 15
        payload = post.call_args.kwargs["json"]
        assert payload["fields"]["assignee"] == {
            "accountId": "557058:12345678-1234-1234-1234-1234567890ab"
        }

    def test_jira_omite_assignee_si_asignado_es_nombre_de_equipo(
        self, alerta_critica, configuracion_simulada
    ):
        configuracion_simulada["general"]["simulacion"] = False
        configuracion_simulada["tickets"]["modo_simulado"] = False
        configuracion_simulada["tickets"]["sistema"] = "jira"
        configuracion_simulada["tickets"]["jira"].update(
            {
                "url": "https://example.atlassian.net",
                "clave_proyecto": "SOC",
                "tipo_incidencia": "Incidente",
                "usar_account_id": True,
            }
        )
        respuesta = MagicMock()
        respuesta.json.return_value = {"key": "SOC-2"}
        respuesta.raise_for_status.return_value = None
        with (
            patch.dict("os.environ", {"JIRA_USUARIO": "u", "JIRA_TOKEN_API": "t"}),
            patch("acciones.requests.post", return_value=respuesta) as post,
        ):
            resultado = crear_ticket(
                alerta_critica,
                {"titulo": "X", "asignado": "equipo-soc"},
                configuracion_simulada,
            )
        assert resultado.exitoso is True
        payload = post.call_args.kwargs["json"]
        assert "assignee" not in payload["fields"]

    def test_registrar_evidencia_crea_archivo(
        self, alerta_fuerza_bruta, configuracion_simulada, tmp_path
    ):
        configuracion_simulada["general"]["directorio_evidencia"] = str(tmp_path)
        resultado = registrar_evidencia(
            alerta_fuerza_bruta,
            {"recolectar": ["ip_origen", "intentos_fallidos"]},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        archivos = list(tmp_path.glob("*_evidencia.json"))
        assert len(archivos) == 1

    def test_evidencia_filtra_campos_solicitados(
        self, alerta_fuerza_bruta, configuracion_simulada, tmp_path
    ):
        configuracion_simulada["general"]["directorio_evidencia"] = str(tmp_path)
        registrar_evidencia(
            alerta_fuerza_bruta,
            {"recolectar": ["ip_origen", "intentos_fallidos"]},
            configuracion_simulada,
        )
        archivo = next(tmp_path.glob("*_evidencia.json"))
        datos = json.loads(archivo.read_text(encoding="utf-8"))
        assert datos["datos_recolectados"]["ip_origen"] == "203.0.113.10"
        assert datos["datos_recolectados"]["intentos_fallidos"] == 50
        assert "protocolo" not in datos["datos_recolectados"]
        assert "datos_alerta" not in datos
        assert datos["metadata_minima"]["tipo_alerta"] == "fuerza_bruta"

    def test_evidencia_resuelve_alias_de_playbook(
        self, configuracion_simulada, tmp_path
    ):
        configuracion_simulada["general"]["directorio_evidencia"] = str(tmp_path)
        alerta = Alerta(
            tipo_alerta=TipoAlerta.ESCALADA_PRIVILEGIOS,
            ip_origen="192.0.2.12",
            usuario_objetivo="jperez",
            detalles={"proceso": "sudo", "proceso_padre": "bash"},
        )
        registrar_evidencia(
            alerta,
            {"recolectar": ["nombre_proceso", "cuenta_usuario", "proceso_padre"]},
            configuracion_simulada,
        )
        datos = json.loads(next(tmp_path.glob("*_evidencia.json")).read_text(encoding="utf-8"))
        assert datos["datos_recolectados"]["nombre_proceso"] == "sudo"
        assert datos["datos_recolectados"]["cuenta_usuario"] == "jperez"
        assert datos["datos_recolectados"]["proceso_padre"] == "bash"

    def test_evidencia_relativa_se_resuelve_contra_raiz_repo(
        self, alerta_fuerza_bruta, configuracion_simulada, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        relativo = "logs/evidencia_test_relativa"
        configuracion_simulada["general"]["directorio_evidencia"] = relativo
        resultado = registrar_evidencia(
            alerta_fuerza_bruta, {"recolectar": ["ip_origen"]}, configuracion_simulada
        )
        assert resultado.exitoso is True
        destino = resolver_ruta(relativo)
        try:
            assert destino == (RAIZ_MODELOS / relativo).resolve()
            assert list(destino.glob("*_evidencia.json"))
            assert not (tmp_path / relativo).exists()
        finally:
            if destino.exists():
                for archivo in destino.glob("*"):
                    archivo.unlink()
                destino.rmdir()

    def test_evidencia_no_sobrescribe_archivos(
        self, alerta_fuerza_bruta, configuracion_simulada, tmp_path
    ):
        configuracion_simulada["general"]["directorio_evidencia"] = str(tmp_path)
        registrar_evidencia(alerta_fuerza_bruta, {}, configuracion_simulada)
        registrar_evidencia(alerta_fuerza_bruta, {}, configuracion_simulada)
        archivos = list(tmp_path.glob("*_evidencia.json"))
        assert len(archivos) == 2

    def test_deshabilitar_cuenta_simulado(self, alerta_fuerza_bruta, configuracion_simulada):
        resultado = deshabilitar_cuenta(
            alerta_fuerza_bruta,
            {"razon": "Prueba de deshabilitacion", "notificar_gerente": False},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        assert resultado.simulacion is True
        assert "administrador" in resultado.mensaje

    def test_aislar_host_simulacion(self, alerta_critica, configuracion_simulada):
        resultado = aislar_host(alerta_critica, {"notificar_usuario": True}, configuracion_simulada)
        assert resultado.exitoso is True
        assert resultado.simulacion is True

    def test_aislar_host_modo_real_no_miente(self, alerta_critica, configuracion_simulada):
        configuracion_simulada["general"]["simulacion"] = False
        resultado = aislar_host(alerta_critica, {}, configuracion_simulada)
        assert resultado.exitoso is False
        assert resultado.simulacion is False
        assert "EDR" in resultado.mensaje
        assert "no esta implementada" in resultado.mensaje

    def test_deshabilitar_cuenta_modo_real_no_miente(
        self, alerta_fuerza_bruta, configuracion_simulada
    ):
        configuracion_simulada["general"]["simulacion"] = False
        resultado = deshabilitar_cuenta(
            alerta_fuerza_bruta, {"razon": "prueba"}, configuracion_simulada
        )
        assert resultado.exitoso is False
        assert resultado.simulacion is False
        assert "IAM" in resultado.mensaje
        assert "no esta implementada" in resultado.mensaje


# ------------------------------------------------------------------
# TESTS DEL MOTOR
# ------------------------------------------------------------------

class TestMotorPlaybook:
    def test_carga_playbooks_reales(self, configuracion_simulada, ruta_playbooks):
        motor = MotorPlaybook(ruta_playbooks, configuracion_simulada)
        assert "fuerza_bruta" in motor.playbooks
        assert motor.playbooks["fuerza_bruta"]["nombre"]

    def test_ejecuta_playbook_fuerza_bruta(
        self, alerta_fuerza_bruta, configuracion_simulada, ruta_playbooks
    ):
        motor = MotorPlaybook(ruta_playbooks, configuracion_simulada)
        reporte = motor.ejecutar(alerta_fuerza_bruta)
        assert reporte.nombre_playbook.startswith("Ataque de Fuerza Bruta")
        assert len(reporte.resultados) == 4
        assert reporte.todo_exitoso is True

    def test_yaml_vacio_no_crashea(self, configuracion_simulada, tmp_path):
        archivo = tmp_path / "vacio.yaml"
        archivo.write_text("", encoding="utf-8")
        motor = MotorPlaybook(archivo, configuracion_simulada)
        assert motor.playbooks == {}

    def test_yaml_malformado(self, configuracion_simulada, tmp_path):
        archivo = tmp_path / "malo.yaml"
        archivo.write_text("playbooks: [\n  - :", encoding="utf-8")
        with pytest.raises(ValueError, match="malformado"):
            MotorPlaybook(archivo, configuracion_simulada)

    def test_playbook_sin_nombre(self, configuracion_simulada, tmp_path):
        archivo = tmp_path / "sin_nombre.yaml"
        archivo.write_text(
            yaml.dump({"playbooks": {"fuerza_bruta": {"pasos": []}}}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match="nombre"):
            MotorPlaybook(archivo, configuracion_simulada)

    def test_paso_no_dict(self, configuracion_simulada, tmp_path):
        archivo = tmp_path / "paso_malo.yaml"
        archivo.write_text(
            yaml.dump(
                {
                    "playbooks": {
                        "fuerza_bruta": {
                            "nombre": "X",
                            "pasos": ["bloquear_ip"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(TypeError, match="diccionario"):
            MotorPlaybook(archivo, configuracion_simulada)


# ------------------------------------------------------------------
# TESTS DE PRINCIPAL / CLI
# ------------------------------------------------------------------

class TestPrincipal:
    def test_rutas_por_defecto_relativas_a_raiz(self):
        assert RAIZ_PRINCIPAL == RAIZ_REPO
        assert RUTA_CONFIG_DEFAULT == RAIZ_REPO / "config" / "configuracion.yaml"
        assert RUTA_PLAYBOOKS_DEFAULT == RAIZ_REPO / "config" / "playbooks.yaml"
        assert RUTA_CONFIG_DEFAULT.exists()
        assert RUTA_PLAYBOOKS_DEFAULT.exists()

    def test_cli_expone_flags_config_y_playbooks(self):
        parser = construir_parser()
        args = parser.parse_args(
            ["--config", "otra.yaml", "--playbooks", "otros.yaml", "--simulacion"]
        )
        assert args.config == "otra.yaml"
        assert args.playbooks == "otros.yaml"
        assert args.simulacion is True

    def test_simulacion_por_defecto_respeta_yaml(self):
        parser = construir_parser()
        args = parser.parse_args([])
        assert resolver_modo_simulacion(args, {"general": {"simulacion": False}}) is False
        assert resolver_modo_simulacion(args, {"general": {"simulacion": True}}) is True

    def test_flags_explicitos_sobrescriben_yaml(self):
        parser = construir_parser()
        args_real = parser.parse_args(["--sin-simulacion"])
        args_sim = parser.parse_args(["--simulacion"])
        cfg = {"general": {"simulacion": True}}
        assert resolver_modo_simulacion(args_real, cfg) is False
        assert resolver_modo_simulacion(args_sim, {"general": {"simulacion": False}}) is True

    def test_reportes_no_colisionan(self, alerta_fuerza_bruta, tmp_path):
        reporte_a = ReporteEjecucion(alerta_fuerza_bruta, "A", "T1110")
        otra = Alerta(tipo_alerta=TipoAlerta.FUERZA_BRUTA, ip_origen="203.0.113.10")
        reporte_b = ReporteEjecucion(otra, "B", "T1110")
        ruta_a = guardar_reporte(reporte_a, str(tmp_path))
        ruta_b = guardar_reporte(reporte_b, str(tmp_path))
        assert ruta_a != ruta_b
        assert ruta_a.exists() and ruta_b.exists()
        assert len(list(tmp_path.glob("*_reporte.json"))) == 2

    def test_main_ejecuta_con_alertas_muestra(self, tmp_path):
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
                str(RAIZ_REPO / "config" / "playbooks.yaml"),
                "--archivo-alertas",
                str(RAIZ_REPO / "alertas" / "alertas_muestra.json"),
                "--directorio-reportes",
                str(tmp_path / "reportes"),
            ]
        )
        assert codigo == 0
        reportes = list((tmp_path / "reportes").glob("*_reporte.json"))
        assert len(reportes) == 5
