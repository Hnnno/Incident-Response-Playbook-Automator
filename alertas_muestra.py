[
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
  },
  {
    "tipo_alerta": "exfiltracion_datos",
    "ip_origen": "198.51.100.77",
    "severidad": "critica",
    "host_objetivo": "db-servidor-prod",
    "timestamp": "2024-11-15T15:10:00",
    "detalles": {
      "bytes_transferidos": 104857600,
      "pais_destino": "Desconocido",
      "protocolo": "FTP",
      "proceso": "ftp.exe"
    }
  },
  {
    "tipo_alerta": "escaneo_puertos",
    "ip_origen": "203.0.113.10",
    "severidad": "media",
    "host_objetivo": "fw-borde-01",
    "timestamp": "2024-11-15T16:00:00",
    "detalles": {
      "puertos_escaneados": 2048,
      "duracion_segundos": 12,
      "tipo_escaneo": "SYN_STEALTH"
    }
  }
]