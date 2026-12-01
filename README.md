# Proyecto Final de Ciberseguridad — Clínica Médica San José S.A.

Entrega final de reto de **Ciberseguridad** (Universidad Tecmilenio).  
**Profesor:** Francisco Gómez Rubio

## Integrantes
- Carlos Gibran Sanchez Galvan
- Roberto Carlos García Alanís
- Ricardo Aldair Delgado de la Fuente

## Evidencia Audiovisual (Simulacro APT29)
- Video demostración en vivo (0:28 min): https://youtu.be/kqaM5y4ZjJs

## Estructura del Repositorio

### Parte A — Seguridad de Aplicaciones Web (`lab_flask/`)
Aplicación de laboratorio en **Python y Flask** con datos ficticios que demuestra el comportamiento **antes (vulnerable)** y **después (corregido)** de las tres vulnerabilidades obligatorias más análisis de registros:
- `lab_flask/app_vulnerable.py` — Aplicación base vulnerable a **SQL Injection** (`/login`), **XSS reflejado** (`/buscar`) e **IDOR/BOLA** (`/api/expediente/<id>`).
- `lab_flask/app_segura.py` — Versión corregida con consultas SQL parametrizadas, auto-escapado Jinja2 + CSP, validación de autorización por propietario (`401`/`403`) y bitácora de eventos.
- `lab_flask/test_lab.ps1` — Script automatizado de validación comparativa (Antes vs. Después).
- `lab_flask/flask_security.log` — Registro de eventos generados durante las pruebas de seguridad.

### Parte B — Fortalecimiento Organizacional (`api/`, `terraform/`, `playbook/`, `evidencias/`)
- `api/` — API REST clínica en Node.js (JWT HS256, cifrado AES-256-CBC, Anti-SQLi, Anti-IDOR y `security_monitor.log`).
- `terraform/` — Infraestructura como Código multicloud (`main.tf`) para AWS (VPC, Security Group HTTPS/443, S3 AES-256) y Microsoft Azure (Log Analytics + Azure Policy ISO 27001).
- `playbook/` — Script `playbook_apt29.ps1` (Detección con regla Snort, Contención en Windows Firewall/NIC/AD y Recuperación validada con SHA-256).
- `evidencias/` — Logs de cumplimiento (`azure_policy_compliance_log.json`).

## Comandos de ejecución rápida

### Parte A (Laboratorio Python / Flask)
    pip install -r lab_flask/requirements.txt
    python lab_flask/app_vulnerable.py   # Puerto 5000 (estado vulnerable)
    python lab_flask/app_segura.py       # Puerto 5001 (estado corregido)
    powershell -ExecutionPolicy Bypass -File lab_flask/test_lab.ps1

### Parte B (Controles, IaC y Playbook APT29)
    node api/server.js
    cd terraform
    terraform init -backend=false
    terraform validate
    powershell -ExecutionPolicy Bypass -File playbook/playbook_apt29.ps1
