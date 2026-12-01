# Solución Integral de Ciberseguridad — Clínica Médica San José S.A.

Entrega final de reto de **Ciberseguridad** (Universidad Tecmilenio).  
**Profesor:** Francisco Gómez Rubio

## Integrantes
- Carlos Gibran Sanchez Galvan
- Roberto Carlos García Alanís
- Ricardo Aldair Delgado de la Fuente

## Evidencia Audiovisual (Simulacro APT29)
- Video demostración en vivo (0:28 min): https://youtu.be/kqaM5y4ZjJs

## Estructura del Repositorio
- `api/` — API REST segura en Node.js (JWT HS256, cifrado AES-256-CBC, Anti-SQLi, Anti-IDOR y `security_monitor.log`).
- `terraform/` — Infraestructura como Código multicloud (`main.tf`) para AWS (VPC, Security Group HTTPS/443, S3 AES-256) y Microsoft Azure (Log Analytics + Azure Policy ISO 27001).
- `playbook/` — Script `playbook_apt29.ps1` (Detección con regla Snort, Contención en Windows Firewall/NIC/AD y Recuperación validada con SHA-256).
- `evidencias/` — Logs de cumplimiento (`azure_policy_compliance_log.json`) y capturas/diagrama.

## Comandos rápidos de ejecución

    node api/server.js
    cd terraform && terraform init -backend=false && terraform validate
    powershell -ExecutionPolicy Bypass -File playbook/playbook_apt29.ps1
