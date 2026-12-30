# IR Playbook Automator

Sistema de respuesta automatizada a incidentes de seguridad. Ingesta alertas, las mapea a playbooks definidos en YAML alineados con el framework **MITRE ATT&CK**, y ejecuta una cadena de acciones de forma automática: bloqueo de IPs, notificaciones, creación de tickets y recolección de evidencia forense.

Repositorio: [https://github.com/Hnnno/Incident-Response-Playbook-Automator](https://github.com/Hnnno/Incident-Response-Playbook-Automator)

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
- [SLM local](#slm-local)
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

El sistema funciona en **modo simulacion por defecto** (`general.simulacion: true` en `config/configuracion.yaml`). Ninguna accion real se ejecuta sobre el sistema hasta que se desactive la simulacion en YAML o se pase `--sin-simulacion`.

Las acciones `aislar_host` y `deshabilitar_cuenta` no tienen integracion real de EDR/IAM: en modo real devuelven `exitoso=False` con un mensaje explicito.

---

## Arquitectura

```
Incident-Response-Playbook-Automator/
├── config/
│   ├── playbooks.yaml        # Definicion declarativa de playbooks (MITRE-mapeados)
│   └── configuracion.yaml    # SMTP, ticketing, firewall, modo simulacion
├── src/
│   ├── principal.py          # Punto de entrada CLI
│   ├── modelos_alerta.py     # Dataclasses: Alerta, ResultadoAccion, ReporteEjecucion
│   ├── parser_alertas.py     # Ingesta desde archivo JSON o dict
│   ├── motor_playbook.py     # Motor de ejecucion paso a paso
│   ├── slm/                  # Clasificador SLM + baseline (JSON validado)
│   └── acciones/
│       └── __init__.py       # bloquear_ip, aislar_host, deshabilitar_cuenta,
│                             # enviar_notificacion, crear_ticket, registrar_evidencia
├── alertas/
│   └── alertas_muestra.json  # Alertas de ejemplo para demo y pruebas
├── tests/
│   ├── test_playbook.py      # Tests unitarios (pytest)
│   └── test_parser_alertas.py  # Casos borde de timestamps y tipo_alerta
├── .github/workflows/ci.yml  # ruff check . && pytest -q
├── logs/                     # Se crea en ejecucion (ignorado por git)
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
| `phishing`              | T1566     | Alta      | Email → Ticket → Evidencia                                  |
| `acceso_anomalo_cloud`  | T1078     | Alta      | Deshabilitar cuenta → Email → Ticket → Evidencia            |

---

## Requisitos

- Python 3.11 o superior
- Dependencias listadas en `requirements.txt`

```
pyyaml>=6.0
requests>=2.31.0
pytest>=7.4.0
pytest-cov>=4.1.0
ruff>=0.6.0
```

---

## Instalacion

```bash
git clone https://github.com/Hnnno/Incident-Response-Playbook-Automator.git
cd Incident-Response-Playbook-Automator
pip install -r requirements.txt
```

---

## Uso

Ejecutar desde la raiz del repositorio. Las rutas por defecto de configuracion y playbooks se resuelven contra esa raiz.

**Ejecutar con alertas de muestra (modo simulacion):**

```bash
python src/principal.py
```

**Ejecutar con archivo de alertas propio:**

```bash
python src/principal.py --archivo-alertas alertas/alertas_muestra.json
```

**Especificar configuracion, playbooks y directorio de reportes:**

```bash
python src/principal.py \
  --config config/configuracion.yaml \
  --playbooks config/playbooks.yaml \
  --archivo-alertas alertas/alertas_muestra.json \
  --directorio-reportes logs/reportes
```

**Forzar simulacion o modo real:**

```bash
python src/principal.py --simulacion
python src/principal.py --sin-simulacion
```

Si no se pasa `--simulacion` ni `--sin-simulacion`, se usa `general.simulacion` del YAML.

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

En modo real, `aislar_host` y `deshabilitar_cuenta` fallan de forma controlada porque la integracion EDR/IAM no esta implementada. `bloquear_ip` rechaza loopback, link-local e IPs privadas salvo que `firewall.permitir_ips_privadas` sea `true`. `duracion_minutos` queda documentada en el resultado: iptables no expira la regla por si solo.

---

## Estructura del proyecto

### `src/modelos_alerta.py`

Define los dataclasses principales del sistema:

- `TipoAlerta` — enum con los tipos de incidente soportados
- `Severidad` — enum con niveles: `baja`, `media`, `alta`, `critica`
- `Alerta` — modelo central con IP origen validada, timestamps UTC y ID sanitizado
- `ResultadoAccion` — resultado individual de cada paso del playbook
- `ReporteEjecucion` — reporte completo; `todo_exitoso` es falso si no hubo pasos
- `ruta_segura` — impide path traversal al escribir evidencia o reportes

### `src/parser_alertas.py`

Normaliza alertas desde distintas fuentes hacia objetos `Alerta`:

- `desde_dict(datos)` — parsea un diccionario crudo
- `desde_archivo_json(ruta)` — lee y parsea un archivo JSON (lista o alerta individual)
- `desde_json_string(cadena)` — parsea desde string JSON
- `obtener_alertas_muestra()` — carga `alertas/alertas_muestra.json`

### `src/motor_playbook.py`

Carga los playbooks desde YAML y ejecuta cada paso secuencialmente. Para cada alerta:

1. Busca el playbook correspondiente al `tipo_alerta`
2. Itera sobre los pasos definidos
3. Resuelve la funcion de accion desde `REGISTRO_ACCIONES`
4. Acumula los `ResultadoAccion` en un `ReporteEjecucion`
5. Finaliza el reporte con timestamp y estado global

### `src/acciones/__init__.py`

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
  "ip_origen": "203.0.113.50",
  "severidad": "alta",
  "usuario_objetivo": "administrador",
  "host_objetivo": "srv-prod-01",
  "timestamp": "2024-11-15T14:32:00Z",
  "detalles": {
    "intentos_fallidos": 47,
    "ventana_tiempo_segundos": 30,
    "protocolo": "SSH",
    "puerto": 22
  }
}
```

Campos requeridos: `tipo_alerta`, `ip_origen` (IPv4 o IPv6 valida).
Campos opcionales: `severidad` (default: `media`), `timestamp` (default: momento actual UTC), `usuario_objetivo`, `host_objetivo`, `detalles`.

`timestamp` acepta:

- ISO-8601, con o sin zona, inclusive forma compacta (`2024-11-15T14:32:00`, `2024-11-15T14:32:00Z`, `2024-11-15T16:32:00+02:00`, `20240115`)
- Epoch Unix en segundos o milisegundos, como numero o string numerico (`1700000000`, `1700000000000`)

Los epoch se interpretan en UTC. Si el valor absoluto es mayor o igual a `1e12`, se trata como milisegundos; si no, como segundos. Un timestamp invalido hace fallar el parseo de esa alerta.

Las alertas de muestra usan rangos de documentacion RFC 5737 (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`).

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
    timeout_segundos: 15
    usar_tls: true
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
    timeout_segundos: 15
    usar_account_id: true
    # account_id: "557058:xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
```

Los nombres de equipo del playbook (`equipo-soc`) no son `accountId`. Si `tickets.jira.account_id` no esta configurado, el ticket real se crea sin assignee.

`sistema: servicenow` no esta implementado: en modo real `crear_ticket` devuelve un error claro.

### Firewall real con iptables (Linux)

```yaml
firewall:
  sistema: "iptables"
  modo_simulado: false
  permitir_ips_privadas: false
  ips_protegidas:
    - "127.0.0.1"
    - "::1"
  iptables:
    cadena: "INPUT"
    requiere_sudo: true
```

`bloquear_ip` valida la IP, rechaza direcciones protegidas y usa `iptables.cadena` / `iptables.requiere_sudo`. La duracion del bloqueo requiere expiracion externa.

Los umbrales de `configuracion.yaml` documentan criterios de deteccion previstos; el motor actual no los evalua.

---

## Tests

```bash
ruff check .
pytest -q
pytest tests/ -v
```

Ejecutar con reporte de cobertura:

```bash
pytest tests/ -v --cov=src --cov-report=term-missing
```

CI (`.github/workflows/ci.yml`) ejecuta `ruff check .` y `pytest -q` en cada push y pull request hacia `main`.

---

## SLM local

Hay un clasificador de alertas con un SLM liviano (default: SmolLM2-360M-Instruct + LoRA) y un baseline de reglas sin dependencias extra. La salida es JSON validado (`tipo`, `severidad`, `resumen`, `accion_recomendada`). El dataset es **sintetico**. Las dependencias pesadas viven en `requirements-slm.txt` y CI no las instala. Resultados medidos: [docs/slm_resultados.md](docs/slm_resultados.md).

```bash
python scripts/generar_dataset_slm.py
PYTHONPATH=src python -m slm --baseline --parsear --archivo alertas/alertas_muestra.json
python src/principal.py --clasificar-slm --slm-modo baseline
```

Documentacion completa: [docs/slm.md](docs/slm.md). Export GGUF Q4_K_M: [docs/slm_export_gguf.md](docs/slm_export_gguf.md).

---

## Roadmap

- [ ] Endpoint REST con FastAPI para recibir alertas desde SIEMs externos
- [ ] Modo daemon que monitorea un directorio de alertas en tiempo real
- [ ] Canal de notificacion por Slack y Microsoft Teams
- [ ] Integracion con TheHive para gestion de casos
- [ ] Enriquecimiento de alertas con feeds de Threat Intelligence (AbuseIPDB, OTX)
- [ ] Integracion real de EDR/IAM para `aislar_host` y `deshabilitar_cuenta`
- [ ] Deploy serverless en AWS Lambda
- [ ] Dashboard de metricas con Grafana
- [ ] SLM: evaluar con alertas reales anonimizadas y servir GGUF via Ollama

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
