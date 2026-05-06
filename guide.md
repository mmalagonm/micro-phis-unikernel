# Guía Maestra: Despliegue de Phishing Detector sobre Unikernel (Nanos) en AWS

Esta guía detalla el proceso de empaquetado y despliegue del detector de phishing (escrito en Go) funcionando como un **Unikernel**.

---

## 1. Tecnologías Utilizadas

*   **Unikernel (Nanos):** Sistema operativo de un solo propósito. Solo incluye las librerías necesarias para ejecutar el binario de Go, eliminando la necesidad de un SO tradicional (Linux, SSH, etc.).
*   **OPS:** Herramienta para compilar, empaquetar y despliegue de unikernels en AWS.
*   **Go (Golang):** El lenguaje en el que está escrito el detector de phishing (`phishingDetector.go`).
*   **AWS (EC2 & S3):** Infraestructura donde se aloja la AMI y se ejecuta la instancia.

---

## 2. Preparación del Envío

### Compilación del Binario
Para que funcione como Unikernel, primero debemos compilar el código fuente de Go para la arquitectura destino:
```bash
go build -o phishingDetector phishingDetector.go
```

### Configuración: `config.json`
El archivo de configuración define el programa principal y los puertos abiertos:
```json
{
  "Program": "phishingDetector",
  "CloudConfig": {
    "Zone": "us-east-1",
    "Flavor": "t3.micro",
    "BucketName": "tu-unique-bucket-name"
  },
  "RunConfig": {
    "Ports": ["8080"]
  }
}
```

---

## 3. Detalle de la Lógica de Detección (Go)

El archivo `phishingDetector.go` contiene la lógica principal. Aquí se explica el funcionamiento de sus componentes:

```go
// Estructura de respuesta que se devuelve al cliente en formato JSON
type Result struct {
	Score      int      `json:"score"`      // Puntuación de riesgo (más alto = más peligroso)
	Level      string   `json:"level"`      // Nivel: OK, SOSPECHOSO, ALTO RIESGO
	Flags      []string `json:"flags"`      // Motivos de la alerta
	Details    map[string]string `json:"details"` // Datos extraídos para auditoría
}

// Función principal de análisis de cabeceras de correo
func analyze(headers string) Result {
	// 1. Validación SPF: Si falla el SPF, el remitente no está autorizado por el dominio.
	if containsAny(spf, "fail", "softfail") {
		flags = append(flags, "SPF sospechoso")
		score += 2
	}

	// 2. Validación DKIM/DMARC: La ausencia de firmas digitales aumenta la desconfianza.
	if dkim == "" {
		flags = append(flags, "No DKIM")
		score += 2
	}
	if dmarc == "" {
		flags = append(flags, "No DMARC")
		score += 1
	}

	// 3. Consistencia de identidad: ¿Es el 'From' igual al 'Reply-To'?
	if replyTo != "" && from != replyTo {
		flags = append(flags, "From != Reply-To")
		score += 2
	}

	// 4. Análisis de Red (Received): Buscamos IPs privadas en los saltos intermedios.
	// ... (lógica de detección)

	return Result{Score: score, Level: level, Flags: flags, Details: details}
}
```

---

## 4. Detalle de la Lógica de Detección (Python)

El proyecto también incluye un detector basado en Python para análisis de URLs sospechosas:

```python
def check_url(url):
    # 1. Detección de IPs en el dominio: Los atacantes suelen evitar nombres de dominio legítimos.
    domain_part = url.split('/')[2:3][0] if len(url.split('/')) > 2 else ""
    if any(char.isdigit() for char in domain_part):
        print("[!] ALERTA: La URL utiliza una IP o números sospechosos.")
        return True

    # 2. Palabras clave: Busca términos que incitan a la acción o suplantan identidad.
    keywords = ['login', 'verify', 'bank', 'secure', 'update', 'paypal']
    if any(word in url.lower() for word in keywords):
        print("[!] ALERTA: Palabra clave sospechosa detectada.")
        return True

    return False
```

---

## 5. Resolución de Problemas (Troubleshooting)

### Error: `InvalidParameterValue`
*   **Causa:** Conflicto de puertos entre `config.json` y parámetros de línea de comandos.
*   **Solución:** Definir los puertos solo en el archivo JSON.

---

## 6. Pasos para la Ejecución (Despliegue)

### 6.1 Despliegue del Detector en Go
```bash
AWS_DEFAULT_REGION=us-east-1 ops image create phishingDetector -t aws -c config.json -i phishing-v1
```

### 6.2 Despliegue del Detector en Python
```bash
AWS_DEFAULT_REGION=us-east-1 ops image create --package eyberg/python:3.8.1 -t aws -c phishing-app/config.json -i phishing-py-v1
```

---

## 7. Pasos para la Verificación

### 7.1 Listar Recursos Activos
```bash
AWS_DEFAULT_REGION=us-east-1 ops instance list -t aws -c config.json
```

### 7.2 Prueba de Funcionamiento
```bash
curl -X POST http://<TU_IP_PUBLICA>:8080/analyze --data-binary @correo.eml | jq
```

---

## 8. Rendimiento y Evidencia Visual

| Métrica | Valor MicroPhis (Unikernel) |
| :--- | :--- |
| **Tiempo de Arranque** | **< 500 ms** |
| **Tamaño de Imagen** | **~15 - 25 MB** |
| **Memoria Base** | **< 32 MB RAM** |

---

## 9. Pasos para la Eliminación y Limpieza

### 9.1 Borrar Instancia
```bash
AWS_DEFAULT_REGION=us-east-1 ops instance delete <NOMBRE_INSTANCIA> -t aws -c config.json
```

### 9.2 Borrar Imagen (AMI)
```bash
AWS_DEFAULT_REGION=us-east-1 ops image delete phishing-v1 -t aws -c config.json
```
