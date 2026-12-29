"""
tests/test_parser_alertas.py - Casos borde de ingesta SIEM/EDR.
Ejecutar con: pytest tests/test_parser_alertas.py -v
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from modelos_alerta import Severidad, TipoAlerta
from parser_alertas import ParserAlertas

ALERTA_BASE = {
    "tipo_alerta": "fuerza_bruta",
    "ip_origen": "203.0.113.9",
}

EPOCH_SEGUNDOS = 1700000000
EPOCH_MILISEGUNDOS = 1700000000000
EPOCH_UTC = datetime(2023, 11, 14, 22, 13, 20, tzinfo=timezone.utc)


def _parsear(**extra):
    datos = dict(ALERTA_BASE)
    datos.update(extra)
    return ParserAlertas().desde_dict(datos)


class TestParserTimestamps:
    def test_timestamp_iso_con_sufijo_z(self):
        alerta = _parsear(timestamp="2024-01-15T10:30:00Z")
        assert alerta.timestamp == datetime(2024, 1, 15, 10, 30, tzinfo=timezone.utc)

    @pytest.mark.parametrize(
        ("timestamp", "esperado"),
        [
            ("20240115", datetime(2024, 1, 15, tzinfo=timezone.utc)),
            ("20240115T103000", datetime(2024, 1, 15, 10, 30, tzinfo=timezone.utc)),
        ],
    )
    def test_timestamp_iso_compacto_no_se_trata_como_epoch(self, timestamp, esperado):
        alerta = _parsear(timestamp=timestamp)
        assert alerta.timestamp == esperado

    @pytest.mark.parametrize(
        "timestamp",
        [
            EPOCH_SEGUNDOS,
            float(EPOCH_SEGUNDOS),
            str(EPOCH_SEGUNDOS),
            EPOCH_MILISEGUNDOS,
            float(EPOCH_MILISEGUNDOS),
            str(EPOCH_MILISEGUNDOS),
        ],
    )
    def test_timestamp_epoch_se_convierte_a_utc(self, timestamp):
        alerta = _parsear(timestamp=timestamp)
        assert alerta.timestamp == EPOCH_UTC
        assert alerta.timestamp.tzinfo is not None
        assert alerta.timestamp.utcoffset().total_seconds() == 0

    @pytest.mark.parametrize("timestamp", [True, False])
    def test_timestamp_booleano_no_se_trata_como_epoch(self, timestamp):
        with pytest.raises(ValueError, match="Timestamp invalido") as exc:
            _parsear(timestamp=timestamp)
        assert repr(timestamp) in str(exc.value)

    def test_timestamp_invalido_incluye_valor_recibido(self):
        valor = "no-es-un-timestamp"
        with pytest.raises(ValueError, match="Timestamp invalido") as exc:
            _parsear(timestamp=valor)
        assert valor in str(exc.value)


class TestParserTipoAlerta:
    def test_tipo_alerta_none_es_desconocido_sin_warning(self, caplog):
        with caplog.at_level("WARNING"):
            alerta = _parsear(tipo_alerta=None)
        assert alerta.tipo_alerta == TipoAlerta.DESCONOCIDO
        assert "Tipo de alerta desconocido" not in caplog.text
        assert "none" not in caplog.text.lower()

    @pytest.mark.parametrize("tipo_alerta", ["", "   "])
    def test_tipo_alerta_vacio_es_desconocido_sin_warning(self, tipo_alerta, caplog):
        with caplog.at_level("WARNING"):
            alerta = _parsear(tipo_alerta=tipo_alerta)
        assert alerta.tipo_alerta == TipoAlerta.DESCONOCIDO
        assert "Tipo de alerta desconocido" not in caplog.text

    def test_tipo_alerta_recorta_espacios(self):
        alerta = _parsear(tipo_alerta="  fuerza_bruta  ")
        assert alerta.tipo_alerta == TipoAlerta.FUERZA_BRUTA

    @pytest.mark.parametrize("tipo_alerta", ["fuerza-bruta", "fuerza bruta", "FUERZA-BRUTA"])
    def test_tipo_alerta_acepta_guiones_y_espacios(self, tipo_alerta):
        alerta = _parsear(tipo_alerta=tipo_alerta)
        assert alerta.tipo_alerta == TipoAlerta.FUERZA_BRUTA

    def test_tipo_alerta_desconocido_sigue_advirtiendo(self, caplog):
        with caplog.at_level("WARNING"):
            alerta = _parsear(tipo_alerta="tipo_inexistente")
        assert alerta.tipo_alerta == TipoAlerta.DESCONOCIDO
        assert "Tipo de alerta desconocido" in caplog.text


class TestParserSeveridadSinCambios:
    def test_severidad_sigue_recortando_y_pasando_a_minusculas(self):
        alerta = _parsear(severidad="  ALTA  ")
        assert alerta.severidad == Severidad.ALTA
