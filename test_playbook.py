"""
tests/test_playbook.py - Tests unitarios del IR Playbook Automator.
Ejecutar con: pytest tests/ -v
"""

import sys
import pytest
from pathlib import Path
from datetime import datetime

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from modelos_alerta import Alerta, TipoAlerta, Severidad, ResultadoAccion, ReporteEjecucion
from parser_alertas import ParserAlertas, obtener_alertas_muestra
from acciones import bloquear_ip, enviar_notificacion, crear_ticket, registrar_evidencia, deshabilitar_cuenta


# ------------------------------------------------------------------
# FIXTURES
# ------------------------------------------------------------------

@pytest.fixture
def configuracion_simulada():
    return {
        "general": {"simulacion": True, "directorio_evidencia": "/tmp/ir_test_evidencia"},
        "notificaciones": {
            "email": {
                "servidor_smtp": "smtp.test.com",
                "puerto_smtp": 587,
                "remitente": "test@test.com",
                "destinatarios": ["soc@test.com"],
            }
        },
        "tickets": {"modo_simulado": True},
        "firewall": {"sistema": "simulado"},
    }


@pytest.fixture
def alerta_fuerza_bruta():
    return Alerta(
        tipo_alerta=TipoAlerta.FUERZA_BRUTA,
        ip_origen="10.0.0.1",
        severidad=Severidad.ALTA,
        usuario_objetivo="administrador",
        host_objetivo="servidor-prueba",
        detalles={"intentos_fallidos": 50, "protocolo": "SSH"},
    )


@pytest.fixture
def alerta_critica():
    return Alerta(
        tipo_alerta=TipoAlerta.MALWARE_DETECTADO,
        ip_origen="192.168.1.100",
        severidad=Severidad.CRITICA,
        host_objetivo="estacion-trabajo-01",
        usuario_objetivo="jlopez",
    )


# ------------------------------------------------------------------
# TESTS DE MODELOS
# ------------------------------------------------------------------

class TestModelosAlerta:
    def test_generacion_id_alerta(self, alerta_fuerza_bruta):
        assert alerta_fuerza_bruta.id_alerta.startswith("FUERZA_BRUTA_")
        assert "10_0_0_1" in alerta_fuerza_bruta.id_alerta

    def test_alerta_a_dict(self, alerta_fuerza_bruta):
        d = alerta_fuerza_bruta.a_dict()
        assert d["tipo_alerta"] == "fuerza_bruta"
        assert d["ip_origen"] == "10.0.0.1"
        assert d["severidad"] == "alta"
        assert d["usuario_objetivo"] == "administrador"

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


# ------------------------------------------------------------------
# TESTS DE ACCIONES
# ------------------------------------------------------------------

class TestAcciones:
    def test_bloquear_ip_simulacion(self, alerta_fuerza_bruta, configuracion_simulada):
        resultado = bloquear_ip(alerta_fuerza_bruta, {"duracion_minutos": 30}, configuracion_simulada)
        assert resultado.exitoso is True
        assert resultado.simulacion is True
        assert "SIMULACION" in resultado.mensaje

    def test_enviar_notificacion_simulacion(self, alerta_fuerza_bruta, configuracion_simulada):
        resultado = enviar_notificacion(
            alerta_fuerza_bruta,
            {"asunto": "Alerta de Prueba", "prioridad": "alta"},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        assert resultado.simulacion is True

    def test_crear_ticket_simulado(self, alerta_critica, configuracion_simulada):
        resultado = crear_ticket(
            alerta_critica,
            {"titulo": "Ticket de Prueba", "categoria": "malware", "asignado": "soc"},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        assert "SOC-" in resultado.mensaje

    def test_registrar_evidencia_crea_archivo(self, alerta_fuerza_bruta, configuracion_simulada, tmp_path):
        configuracion_simulada["general"]["directorio_evidencia"] = str(tmp_path)
        resultado = registrar_evidencia(
            alerta_fuerza_bruta,
            {"recolectar": ["ip_origen", "intentos_fallidos"]},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        archivos = list(tmp_path.glob("*_evidencia.json"))
        assert len(archivos) == 1

    def test_deshabilitar_cuenta_simulado(self, alerta_fuerza_bruta, configuracion_simulada):
        resultado = deshabilitar_cuenta(
            alerta_fuerza_bruta,
            {"razon": "Prueba de deshabilitacion", "notificar_gerente": False},
            configuracion_simulada,
        )
        assert resultado.exitoso is True
        assert "administrador" in resultado.mensaje