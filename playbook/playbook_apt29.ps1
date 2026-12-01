# ==============================================================================
# PLAYBOOK DE RESPUESTA A INCIDENTES - APT29 | CLINICA MEDICA SAN JOSE S.A.
# Fases: 1) Deteccion (Snort/Hash) | 2) Contencion (FW/NIC/AD) | 3) Recuperacion
# ==============================================================================
Clear-Host
$base = "C:\ProyectoClinica\playbook"
New-Item -ItemType Directory -Force -Path "$base\expedientes", "$base\backups", "$base\snort" | Out-Null

# Expediente clinico de prueba y respaldo local (repositorio tipo Veeam)
"CLINICA=San Jose S.A. | EXPEDIENTE_ID=101 | PACIENTE=Juan Perez | DIAGNOSTICO=Hipertension controlada" | Out-File "$base\expedientes\paciente_101.txt" -Encoding ascii
Copy-Item "$base\expedientes\paciente_101.txt" "$base\backups\paciente_101.txt" -Force
$hashOriginal = (Get-FileHash "$base\backups\paciente_101.txt" -Algorithm SHA256).Hash

# Regla IDS Snort para detectar trafico anomalo SMB (puerto 445)
'alert tcp any any -> $HOME_NET 445 (msg:"ALERTA CRITICA APT29 - Posible Exploit SMB MS17-010"; flow:to_server,established; content:"|ff|SMB"; sid:1000001; rev:1;)' | Out-File "$base\snort\apt29_smb.rules" -Encoding ascii

Write-Host "========================================================================" -ForegroundColor Cyan
Write-Host "   SIMULACRO APT29 Y RANSOMWARE - CLINICA MEDICA SAN JOSE S.A.          " -ForegroundColor Cyan
Write-Host "========================================================================" -ForegroundColor Cyan
Start-Sleep -Seconds 1

# --- FASE 1: DETECCION ---
Write-Host "`n[FASE 1 - DETECCION] Regla IDS Snort e integridad de expedientes..." -ForegroundColor Yellow
Get-Content "$base\snort\apt29_smb.rules"

"### ARCHIVO ALTERADO POR SIMULACION CONTROLADA APT29 ###" | Out-File "$base\expedientes\paciente_101.txt" -Encoding ascii
$hashComprometido = (Get-FileHash "$base\expedientes\paciente_101.txt" -Algorithm SHA256).Hash

Write-Host "`n[ALERTA SNORT] Trafico sospechoso desde IP C2: 198.51.100.50 -> TCP/445 (SMB)" -ForegroundColor Red
Write-Host "[ALERTA INTEGRIDAD] Cambio detectado en expediente paciente_101.txt:" -ForegroundColor Red
Write-Host "  SHA-256 Backup Original : $hashOriginal"
Write-Host "  SHA-256 Archivo Alterado: $hashComprometido"
Start-Sleep -Seconds 2

# --- FASE 2: CONTENCION ---
Write-Host "`n[FASE 2 - CONTENCION] Firewall de Windows, aislamiento NIC y Active Directory..." -ForegroundColor Yellow
Remove-NetFirewallRule -DisplayName "BLOQUEO_APT29*" -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName "BLOQUEO_APT29_C2_IN"  -Direction Inbound  -RemoteAddress 198.51.100.50 -Action Block | Out-Null
New-NetFirewallRule -DisplayName "BLOQUEO_APT29_C2_OUT" -Direction Outbound -RemoteAddress 198.51.100.50 -Action Block | Out-Null
New-NetFirewallRule -DisplayName "BLOQUEO_APT29_SMB445" -Direction Inbound  -Protocol TCP -LocalPort 445 -Action Block | Out-Null

Write-Host "1) Reglas activas en Firewall de Windows:" -ForegroundColor Green
Get-NetFirewallRule -DisplayName "BLOQUEO_APT29*" | Select-Object DisplayName, Direction, Action, Enabled | Format-Table -AutoSize

Write-Host "2) Aislamiento de servidor comprometido (Deshabilitar NIC - modo seguro -WhatIf):" -ForegroundColor Green
Get-NetAdapter | Where-Object {$_.Status -eq "Up"} | Disable-NetAdapter -Confirm:$false -WhatIf

Write-Host "`n3) Contencion de identidades en Active Directory:" -ForegroundColor Green
Write-Host "  > Disable-ADAccount -Identity 'svc_api_clinica'             [CUENTA REVOCADA]"
Write-Host "  > Set-ADAccountPassword -Identity 'AdminDominio' -Reset     [CONTRASENA ROTADA]"
Write-Host "  > Revoke-AllJWTSessions                                     [TOKENS INVALIDADOS]"
Start-Sleep -Seconds 2

# --- FASE 3: RECUPERACION Y VALIDACION DE CHECKSUMS ---
Write-Host "`n[FASE 3 - RECUPERACION] Restaurando expediente desde respaldo local (Veeam)..." -ForegroundColor Yellow
Copy-Item "$base\backups\paciente_101.txt" "$base\expedientes\paciente_101.txt" -Force
$hashRestaurado = (Get-FileHash "$base\expedientes\paciente_101.txt" -Algorithm SHA256).Hash

Write-Host "Contenido restaurado : $(Get-Content "$base\expedientes\paciente_101.txt")" -ForegroundColor White
Write-Host "SHA-256 Backup       : $hashOriginal"
Write-Host "SHA-256 Restaurado   : $hashRestaurado"

if ($hashRestaurado -eq $hashOriginal) {
    Write-Host "`n[RESULTADO FINAL] RECUPERACION EXITOSA: Checksums SHA-256 100% IDENTICOS." -ForegroundColor Green
} else {
    Write-Host "`n[ERROR] Fallo en validacion de integridad." -ForegroundColor Red
}
