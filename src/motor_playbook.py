"""
motor_playbook.py - Motor de ejecucion de playbooks de respuesta a incidentes.
Carga la definicion del playbook segun el tipo de alerta y ejecuta cada paso.
"""

from __future__ import annotations

import logging
from pathlib import Path

import yaml

from acciones import REGISTRO_ACCIONES
from modelos_alerta import Alerta, ReporteEjecucion, ResultadoAccion

logger = logging.getLogger(__name__)


class MotorPlaybook:
    """
    Carga playbooks desde YAML y los ejecuta paso a paso
    para cada alerta recibida.
    """

    def __init__(self, ruta_playbooks: str | Path, configuracion: dict):
        self.configuracion = configuracion or {}
        self.playbooks = self._cargar_playbooks(ruta_playbooks)
        logger.info("Playbooks cargados: %s", list(self.playbooks.keys()))

    def _cargar_playbooks(self, ruta: str | Path) -> dict:
        path = Path(ruta)
        if not path.exists():
            raise FileNotFoundError(f"Archivo de playbooks no encontrado: {path}")

        try:
            with open(path, "r", encoding="utf-8") as f:
                datos = yaml.safe_load(f)
        except yaml.YAMLError as e:
            raise ValueError(f"YAML de playbooks malformado en {path}: {e}") from e

        if datos is None:
            logger.warning("El archivo de playbooks %s esta vacio", path)
            return {}
        if not isinstance(datos, dict):
            raise TypeError(
                f"El YAML de playbooks debe ser un mapeo, se recibio {type(datos).__name__}"
            )

        playbooks = datos.get("playbooks", {})
        if playbooks is None:
            return {}
        if not isinstance(playbooks, dict):
            raise TypeError("La clave 'playbooks' debe ser un diccionario")

        validados = {}
        for clave, playbook in playbooks.items():
            self._validar_playbook(clave, playbook)
            validados[clave] = playbook
        return validados

    def _validar_playbook(self, clave: str, playbook) -> None:
        if not isinstance(playbook, dict):
            raise TypeError(
                f"El playbook '{clave}' debe ser un diccionario, "
                f"se recibio {type(playbook).__name__}"
            )
        if not playbook.get("nombre"):
            raise ValueError(f"El playbook '{clave}' debe incluir un 'nombre'")
        pasos = playbook.get("pasos")
        if not isinstance(pasos, list):
            raise TypeError(f"El playbook '{clave}' debe incluir 'pasos' como lista")
        for indice, paso in enumerate(pasos, 1):
            if not isinstance(paso, dict):
                raise TypeError(
                    f"El paso #{indice} del playbook '{clave}' debe ser un diccionario"
                )
            if not paso.get("accion"):
                raise ValueError(
                    f"El paso #{indice} del playbook '{clave}' debe incluir 'accion'"
                )
            parametros = paso.get("parametros", {})
            if parametros is None:
                paso["parametros"] = {}
            elif not isinstance(parametros, dict):
                raise TypeError(
                    f"Los parametros del paso #{indice} del playbook '{clave}' "
                    "deben ser un diccionario"
                )

    def ejecutar(self, alerta: Alerta) -> ReporteEjecucion:
        """
        Ejecuta el playbook correspondiente al tipo de alerta.
        Retorna un ReporteEjecucion con el resultado de cada paso.
        """
        clave_playbook = alerta.tipo_alerta.value
        playbook = self.playbooks.get(clave_playbook)

        if not playbook:
            logger.warning("No se encontro playbook para el tipo: %s", clave_playbook)
            reporte = ReporteEjecucion(
                alerta=alerta,
                nombre_playbook="DESCONOCIDO",
                mitre_ttp="N/A",
            )
            reporte.resultados.append(
                ResultadoAccion(
                    "busqueda_playbook",
                    False,
                    f"No existe playbook definido para '{clave_playbook}'",
                )
            )
            reporte.finalizar()
            return reporte

        reporte = ReporteEjecucion(
            alerta=alerta,
            nombre_playbook=playbook.get("nombre", clave_playbook),
            mitre_ttp=playbook.get("mitre_ttp", "N/A"),
        )

        logger.info(
            "\n%s\n"
            "EJECUTANDO PLAYBOOK: %s\n"
            "  ID Alerta  : %s\n"
            "  Severidad  : %s\n"
            "  IP Origen  : %s\n"
            "  MITRE TTP  : %s\n"
            "%s",
            "=" * 60,
            playbook["nombre"],
            alerta.id_alerta,
            alerta.severidad.value.upper(),
            alerta.ip_origen,
            playbook.get("mitre_ttp", "N/A"),
            "=" * 60,
        )

        pasos = playbook.get("pasos", [])
        for i, paso in enumerate(pasos, 1):
            nombre_accion = paso.get("accion")
            parametros = paso.get("parametros", {}) or {}

            logger.info("  [%s/%s] Ejecutando accion: %s", i, len(pasos), nombre_accion)

            funcion_accion = REGISTRO_ACCIONES.get(nombre_accion)
            if not funcion_accion:
                resultado = ResultadoAccion(
                    nombre_accion,
                    False,
                    f"Accion '{nombre_accion}' no encontrada en el registro",
                )
                logger.error("  ERROR: %s", resultado.mensaje)
            else:
                try:
                    resultado = funcion_accion(alerta, parametros, self.configuracion)
                    estado = "OK" if resultado.exitoso else "FALLO"
                    logger.info("  [%s] %s: %s", estado, nombre_accion, resultado.mensaje)
                except Exception as e:
                    resultado = ResultadoAccion(
                        nombre_accion, False, f"Excepcion no controlada: {e}"
                    )
                    logger.exception("  ERROR en %s", nombre_accion)

            reporte.resultados.append(resultado)

        reporte.finalizar()

        duracion = (reporte.completado_en - reporte.iniciado_en).total_seconds()
        logger.info(
            "\n%s\n"
            "Playbook completado en %.2fs\n"
            "  Pasos exitosos : %s/%s\n"
            "  Pasos fallidos : %s\n"
            "%s\n",
            "-" * 60,
            duracion,
            sum(1 for r in reporte.resultados if r.exitoso),
            len(reporte.resultados),
            len(reporte.acciones_fallidas),
            "-" * 60,
        )

        return reporte
