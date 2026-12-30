"""
slm - Clasificacion y resumen de alertas con un modelo de lenguaje pequeno.

El paquete no importa transformers/peft al cargarse: CI y el pipeline base
siguen funcionando solo con la biblioteca estandar. El modelo se carga de
forma perezosa cuando hay un adaptador local y las dependencias opcionales.
"""

from slm.baseline import clasificar_baseline
from slm.esquema import CAMPOS_SALIDA, validar_salida
from slm.inferencia import analizar_alerta, analizar_desde_parser
from slm.reparar import parsear_y_reparar

__all__ = [
    "CAMPOS_SALIDA",
    "analizar_alerta",
    "analizar_desde_parser",
    "clasificar_baseline",
    "parsear_y_reparar",
    "validar_salida",
]
