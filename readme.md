# IR Playbook Automator

Sistema de respuesta automatizada a incidentes de seguridad. Ingesta alertas, las mapea a playbooks definidos en YAML alineados con el framework **MITRE ATT&CK**, y ejecuta una cadena de acciones de forma automática: bloqueo de IPs, notificaciones, creación de tickets y recolección de evidencia forense.

---

## Indice

- [Descripcion](#descripcion)
- [Arquitectura](#arquitectura)
- [Tipos de alerta soportados](#tipos-de-alerta-soportados)
- [Requisitos](#requisitos)
- [Instalacion](#instalacion)
- [Uso](#uso)
- [Estructura del proyecto](#estructura-del-proyecto)
- [Formato de alerta](#formato-de-alerta)
- [Agregar un nuevo playbook](#agregar-un-nuevo-playbook)
- [Agregar una nueva accion](#agregar-una-nueva-accion)
- [Configuracion para produccion](#configuracion-para-produccion)
- [Tests](#tests)
- [Roadmap](#roadmap)

---

## Descripcion

```
Alerta ingresada → Playbook identificado → Acciones ejecutadas → Reporte guardado
       |                    |                       |                    |
  JSON / dict          playbooks.yaml          bloquear_ip         JSON + log
                        (MITRE TTP)           enviar_email       Evidencia JSON
                                              crear_ticket         Audit trail
```

El sistema funciona en **modo simulacion por defecto**, lo que significa que ninguna accion real se ejecuta sobre el sistema hasta que se habilite explicitamente. Esto permite iterar y probar playbooks sin riesgo.

---

## Arquitectura

```
ir-playbook-automator/
├── config/
│   ├── playbooks.yaml        # Definicion declarativa de playbooks (MITRE-mapeados)
│   └── configuracion.yaml    # SMTP, ticketing, firewall, modo simulacion
├── src/
│   ├── principal.py          # Punto de entrada CLI
│   ├── modelos_alerta.py     # Dataclasses: Alerta, ResultadoAccion, ReporteEjecucion
│   ├── parser_alertas.py     # Ingesta desde archivo JSON o dict
│   ├── motor_playbook.py     # Motor de ejecucion paso a paso
│   └── acciones/
│       └── __init__.py       # bloquear_ip, aislar_host, deshabilitar_cuenta,
│                             # enviar_notificacion, crear_ticket, registrar_evidencia
├── alertas/
│   └── alertas_muestra.json  # Alertas de ejemplo para demo y pruebas
├── tests/
│   └── test_playbook.py      # 15 tests unitarios (pytest)
├── logs/
│   ├── evidencia/            # Archivos JSON de evidencia por incidente
│   └── reportes/             # Reportes completos de ejecucion de playbook
└── requirements.txt
```

---

## Tipos de alerta soportados

| Tipo de alerta          | MITRE TTP | Severidad | Acciones ejecutadas                                         |
|-------------------------|-----------|-----------|-------------------------------------------------------------|
| `fuerza_bruta`          | T1110     | Alta      | Bloquear IP → Email → Ticket → Evidencia                    |
| `malware_detectado`     | T1204     | Critica   | Aislar host → Email → Ticket → Evidencia                    |
| `escalada_privilegios`  | T1068     | Critica   | Deshabilitar cuenta → Email → Ticket → Evidencia            |
| `exfiltracion_datos`    | T1048     | Critica   | Bloquear IP (24h) → Email → Ticket → Evidencia              |
| `escaneo_puertos`       | T1046     | Media     | Bloquear IP (30min) → Email → Ticket                        |

---

## Requisitos

- Python 3.11 o superior
- Dependencias listadas en `requirements.txt`

```
pyyaml>=6.0
requests>=2.31.0
pytest>=7.4.0
pytest-cov>=4.1.0
```

---

## Instalacion

```bash
git clone https://github.com/tu-usuario/ir-playbook-automator
cd ir-playbook-automator
pip install -r requirements.txt
```

---

## Uso

**Ejecutar con alertas de muestra (modo simulacion):**

```bash
cd src
python principal.py
```

**Ejecutar con archivo de alertas propio:**

```bash
python principal.py --archivo-alertas ../alertas/alertas_muestra.json
```

**Especificar directorio de reportes:**

```bash
python principal.py --archivo-alertas ../alertas/alertas_muestra.json --directorio-reportes ../reportes/
```

**Ejecutar acciones reales (requiere configuracion completa):**

```bash
python principal.py --sin-simulacion
```

**Salida esperada:**

```
=================================================================
  RESUMEN DE EJECUCION - IR PLAYBOOK AUTOMATOR
=================================================================
  Total alertas procesadas : 5
  Playbooks exitosos       : 5
  Playbooks con errores    : 0
-----------------------------------------------------------------
  [ALTA   ] fuerza_bruta              | Ataque de Fuerza Bruta Detec | OK
  [MEDIA  ] escaneo_puertos           | Escaneo de Puertos Detectado | OK
  [CRITICA] escalada_privilegios      | Intento de Escalada de Privi | OK
  [CRITICA] exfiltracion_datos        | Posible Exfiltracion de Dato | OK
  [CRITICA] malware_detectado         | Malware o Archivo Sospechoso | OK
=================================================================
```

---

## Estructura del proyecto

### `modelos_alerta.py`

Define los dataclasses principales del sistema:

- `TipoAlerta` — enum con los tipos de incidente soportados
- `Severidad` — enum con niveles: `baja`, `media`, `alta`, `critica`
- `Alerta` — modelo central con IP origen, usuario, host, detalles y generacion automatica de ID
- `ResultadoAccion` — resultado individual de cada paso del playbook
- `ReporteEjecucion` — reporte completo de la ejecucion con metadatos, resultados y estado final

### `parser_alertas.py`

Normaliza alertas desde distintas fuentes hacia objetos `Alerta`:

- `desde_dict(datos)` — parsea un diccionario crudo
- `desde_archivo_json(ruta)` — lee y parsea un archivo JSON (lista o alerta individual)
- `desde_json_string(cadena)` — parsea desde string JSON
- `obtener_alertas_muestra()` — genera alertas de demo sin necesidad de archivo

### `motor_playbook.py`

Carga los playbooks desde YAML y ejecuta cada paso secuencialmente. Para cada alerta:

1. Busca el playbook correspondiente al `tipo_alerta`
2. Itera sobre los pasos definidos
3. Resuelve la funcion de accion desde `REGISTRO_ACCIONES`
4. Acumula los `ResultadoAccion` en un `ReporteEjecucion`
5. Finaliza el reporte con timestamp y estado global

### `acciones/__init__.py`

Contiene todas las funciones de respuesta disponibles y el `REGISTRO_ACCIONES`:

| Accion                | Descripcion                                               |
|-----------------------|-----------------------------------------------------------|
| `bloquear_ip`         | Bloquea la IP origen via iptables (o simulado)            |
| `aislar_host`         | Corta la conectividad del host afectado                   |
| `deshabilitar_cuenta` | Deshabilita la cuenta de usuario comprometida             |
| `enviar_notificacion` | Envia email al equipo SOC via SMTP                        |
| `crear_ticket`        | Crea incidente en Jira o sistema simulado                 |
| `registrar_evidencia` | Guarda evidencia forense en archivo JSON                  |

---

## Formato de alerta

Las alertas se definen como objetos JSON con los siguientes campos:

```json
{
  "tipo_alerta": "fuerza_bruta",
  "ip_origen": "45.33.32.156",
  "severidad": "alta",
  "usuario_objetivo": "administrador",
  "host_objetivo": "srv-dc-01",
  "timestamp": "2024-11-15T14:32:00",
  "detalles": {
    "intentos_fallidos": 87,
    "ventana_tiempo_segundos": 45,
    "protocolo": "RDP",
    "puerto": 3389
  }
}
```

Campos requeridos: `tipo_alerta`, `ip_origen`.
Campos opcionales: `severidad` (default: `media`), `timestamp` (default: momento actual), `usuario_objetivo`, `host_objetivo`, `detalles`.

---

## Agregar un nuevo playbook

Editar `config/playbooks.yaml` y agregar una nueva clave bajo `playbooks:`:

```yaml
playbooks:

  acceso_no_autorizado:
    nombre: "Acceso No Autorizado Detectado"
    descripcion: "Intento de acceso fuera de horario o desde ubicacion inusual"
    severidad: alta
    mitre_ttp: "T1078"
    pasos:
      - accion: bloquear_ip
        parametros:
          duracion_minutos: 120
          razon: "Acceso no autorizado detectado"
      - accion: enviar_notificacion
        parametros:
          asunto: "[ALERTA] Acceso no autorizado"
          prioridad: alta
      - accion: crear_ticket
        parametros:
          titulo: "Acceso No Autorizado - IP Bloqueada"
          categoria: "acceso_indebido"
          asignado: "equipo-iam"
      - accion: registrar_evidencia
        parametros:
          recolectar: ["ip_origen", "usuario_objetivo", "hora_acceso"]
```

No se requiere modificar codigo Python. El motor carga el playbook automaticamente por la clave `tipo_alerta`.

---

## Agregar una nueva accion

Definir la funcion en `src/acciones/__init__.py` y registrarla:

```python
def mi_accion_personalizada(alerta: Alerta, parametros: dict, configuracion: dict) -> ResultadoAccion:
    simulacion = configuracion.get("general", {}).get("simulacion", True)
    # logica de la accion
    mensaje = f"[SIMULACION] Accion ejecutada sobre {alerta.ip_origen}"
    return ResultadoAccion("mi_accion_personalizada", True, mensaje, simulacion=simulacion)


REGISTRO_ACCIONES["mi_accion_personalizada"] = mi_accion_personalizada
```

Luego referenciarla en cualquier playbook con `accion: mi_accion_personalizada`.

---

## Configuracion para produccion

### Notificaciones por email

Configurar variable de entorno:

```bash
export EMAIL_CONTRASENA="contrasena-smtp"
```

Editar `config/configuracion.yaml`:

```yaml
general:
  simulacion: false

notificaciones:
  email:
    servidor_smtp: "smtp.gmail.com"
    puerto_smtp: 587
    remitente: "alertas-soc@tudominio.com"
    destinatarios:
      - "equipo-soc@tudominio.com"
      - "gerente-seguridad@tudominio.com"
```

### Integracion con Jira

```bash
export JIRA_USUARIO="tu-usuario"
export JIRA_TOKEN_API="tu-token-api"
```

```yaml
tickets:
  sistema: "jira"
  modo_simulado: false
  jira:
    url: "https://tuempresa.atlassian.net"
    clave_proyecto: "SOC"
    tipo_incidencia: "Incidente"
```

### Firewall real con iptables (Linux)

```yaml
firewall:
  sistema: "iptables"
  modo_simulado: false
  iptables:
    cadena: "INPUT"
    requiere_sudo: true
```

---

## Tests

```bash
pytest tests/ -v
```

```
tests/test_playbook.py::TestModelosAlerta::test_generacion_id_alerta       PASSED
tests/test_playbook.py::TestModelosAlerta::test_alerta_a_dict              PASSED
tests/test_playbook.py::TestModelosAlerta::test_resultado_accion_exitoso   PASSED
tests/test_playbook.py::TestModelosAlerta::test_resultado_accion_fallido   PASSED
tests/test_playbook.py::TestModelosAlerta::test_reporte_todo_exitoso       PASSED
tests/test_playbook.py::TestModelosAlerta::test_reporte_con_fallos         PASSED
tests/test_playbook.py::TestParserAlertas::test_parseo_dict_valido         PASSED
tests/test_playbook.py::TestParserAlertas::test_tipo_desconocido           PASSED
tests/test_playbook.py::TestParserAlertas::test_alertas_muestra_no_vacias  PASSED
tests/test_playbook.py::TestParserAlertas::test_alertas_muestra_campos_requeridos PASSED
tests/test_playbook.py::TestAcciones::test_bloquear_ip_simulacion          PASSED
tests/test_playbook.py::TestAcciones::test_enviar_notificacion_simulacion  PASSED
tests/test_playbook.py::TestAcciones::test_crear_ticket_simulado           PASSED
tests/test_playbook.py::TestAcciones::test_registrar_evidencia_crea_archivo PASSED
tests/test_playbook.py::TestAcciones::test_deshabilitar_cuenta_simulado    PASSED

15 passed in 0.06s
```

Ejecutar con reporte de cobertura:

```bash
pytest tests/ -v --cov=src --cov-report=term-missing
```

---

## Roadmap

- [ ] Endpoint REST con FastAPI para recibir alertas desde SIEMs externos
- [ ] Modo daemon que monitorea un directorio de alertas en tiempo real
- [ ] Canal de notificacion por Slack y Microsoft Teams
- [ ] Integracion con TheHive para gestion de casos
- [ ] Enriquecimiento de alertas con feeds de Threat Intelligence (AbuseIPDB, OTX)
- [ ] Deploy serverless en AWS Lambda
- [ ] Dashboard de metricas con Grafana

---

## Proyectos relacionados

Este proyecto se integra naturalmente con:

- **Log Analyzer** — genera alertas que este sistema consume y ejecuta
- **IAM Audit Tool** — puede disparar `deshabilitar_cuenta` desde hallazgos de auditoria
- **Threat Intel Feed Aggregator** — enriquece alertas con contexto de IoCs antes de ejecutar el playbook

---

## Licencia

MIT — libre para usar, modificar y distribuir.

---

*Desarrollado como parte de un portfolio Blue Team / SOC. Alineado con el framework MITRE ATT&CK.*