"""
motor_playbook.py - Motor de ejecucion de playbooks de respuesta a incidentes.
Carga la definicion del playbook segun el tipo de alerta y ejecuta cada paso.
"""

import logging
import yaml
from pathlib import Path

from modelos_alerta import Alerta, TipoAlerta, ResultadoAccion, ReporteEjecucion
from acciones import REGISTRO_ACCIONES

logger = logging.getLogger(__name__)


class MotorPlaybook:
    """
    Carga playbooks desde YAML y los ejecuta paso a paso
    para cada alerta recibida.
    """

    def __init__(self, ruta_playbooks: str | Path, configuracion: dict):
        self.configuracion = configuracion
        self.playbooks = self._cargar_playbooks(ruta_playbooks)
        logger.info(f"Playbooks cargados: {list(self.playbooks.keys())}")

    def _cargar_playbooks(self, ruta: str | Path) -> dict:
        with open(ruta, "r", encoding="utf-8") as f:
            datos = yaml.safe_load(f)
        return datos.get("playbooks", {})

    def ejecutar(self, alerta: Alerta) -> ReporteEjecucion:
        """
        Ejecuta el playbook correspondiente al tipo de alerta.
        Retorna un ReporteEjecucion con el resultado de cada paso.
        """
        clave_playbook = alerta.tipo_alerta.value
        playbook = self.playbooks.get(clave_playbook)

        if not playbook:
            logger.warning(f"No se encontro playbook para el tipo: {clave_playbook}")
            reporte = ReporteEjecucion(
                alerta=alerta,
                nombre_playbook="DESCONOCIDO",
                mitre_ttp="N/A",
            )
            reporte.resultados.append(ResultadoAccion(
                "busqueda_playbook", False,
                f"No existe playbook definido para '{clave_playbook}'"
            ))
            reporte.finalizar()
            return reporte

        reporte = ReporteEjecucion(
            alerta=alerta,
            nombre_playbook=playbook.get("nombre", clave_playbook),
            mitre_ttp=playbook.get("mitre_ttp", "N/A"),
        )

        logger.info(
            f"\n{'='*60}\n"
            f"EJECUTANDO PLAYBOOK: {playbook['nombre']}\n"
            f"  ID Alerta  : {alerta.id_alerta}\n"
            f"  Severidad  : {alerta.severidad.value.upper()}\n"
            f"  IP Origen  : {alerta.ip_origen}\n"
            f"  MITRE TTP  : {playbook.get('mitre_ttp', 'N/A')}\n"
            f"{'='*60}"
        )

        pasos = playbook.get("pasos", [])
        for i, paso in enumerate(pasos, 1):
            nombre_accion = paso.get("accion")
            parametros = paso.get("parametros", {})

            logger.info(f"  [{i}/{len(pasos)}] Ejecutando accion: {nombre_accion}")

            funcion_accion = REGISTRO_ACCIONES.get(nombre_accion)
            if not funcion_accion:
                resultado = ResultadoAccion(
                    nombre_accion, False,
                    f"Accion '{nombre_accion}' no encontrada en el registro"
                )
                logger.error(f"  ERROR: {resultado.mensaje}")
            else:
                try:
                    resultado = funcion_accion(alerta, parametros, self.configuracion)
                    estado = "OK" if resultado.exitoso else "FALLO"
                    logger.info(f"  [{estado}] {nombre_accion}: {resultado.mensaje}")
                except Exception as e:
                    resultado = ResultadoAccion(
                        nombre_accion, False, f"Excepcion no controlada: {e}"
                    )
                    logger.exception(f"  ERROR en {nombre_accion}: {e}")

            reporte.resultados.append(resultado)

        reporte.finalizar()

        duracion = (reporte.completado_en - reporte.iniciado_en).total_seconds()
        logger.info(
            f"\n{'─'*60}\n"
            f"Playbook completado en {duracion:.2f}s\n"
            f"  Pasos exitosos : {sum(1 for r in reporte.resultados if r.exitoso)}/{len(reporte.resultados)}\n"
            f"  Pasos fallidos : {len(reporte.acciones_fallidas)}\n"
            f"{'─'*60}\n"
        )

        return reporte