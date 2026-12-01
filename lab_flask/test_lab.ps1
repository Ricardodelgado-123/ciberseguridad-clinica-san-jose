Write-Host "=== PRUEBAS COMPARATIVAS: ANTES (VULNERABLE :5000) VS DESPUES (SEGURA :5001) ===" -ForegroundColor Cyan

# --- 1. SQL INJECTION ---
Write-Host "`n[1] SQL INJECTION en /login (payload: dr_garcia' --)" -ForegroundColor Yellow
$sqliBody = @{ username = "dr_garcia' --"; password = "x" } | ConvertTo-Json -Compress
$rVuln = Invoke-RestMethod -Uri "http://127.0.0.1:5000/login" -Method Post -ContentType "application/json" -Body $sqliBody
Write-Host "  ANTES (Vulnerable) : LOGIN EVADIDO -> $($rVuln | ConvertTo-Json -Compress)" -ForegroundColor Red
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:5001/login" -Method Post -ContentType "application/json" -Body $sqliBody | Out-Null
} catch {
    Write-Host "  DESPUES (Segura)   : BLOQUEADO (401) -> $($_.Exception.Message)" -ForegroundColor Green
}

# --- 2. CROSS-SITE SCRIPTING (XSS) ---
Write-Host "`n[2] CROSS-SITE SCRIPTING (XSS) en /buscar" -ForegroundColor Yellow
$xssUrl = "?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
$xVuln = (Invoke-WebRequest -Uri "http://127.0.0.1:5000/buscar$xssUrl" -UseBasicParsing).Content
$xSeg  = (Invoke-WebRequest -Uri "http://127.0.0.1:5001/buscar$xssUrl" -UseBasicParsing).Content
Write-Host "  ANTES (Vulnerable) : $xVuln" -ForegroundColor Red
Write-Host "  DESPUES (Segura)   : $xSeg" -ForegroundColor Green

# --- 3. IDOR / BOLA ---
Write-Host "`n[3] CONTROL DE ACCESO ROTO (IDOR/BOLA) en /api/expediente/102" -ForegroundColor Yellow
$iVuln = Invoke-RestMethod -Uri "http://127.0.0.1:5000/api/expediente/102" -Method Get
Write-Host "  ANTES (Vulnerable) : EXPEDIENTE AJENO EXPUESTO -> $($iVuln | ConvertTo-Json -Compress)" -ForegroundColor Red

$loginOk = @{ username = "dr_garcia"; password = "demo123" } | ConvertTo-Json -Compress
Invoke-RestMethod -Uri "http://127.0.0.1:5001/login" -Method Post -ContentType "application/json" -Body $loginOk -SessionVariable sesionSeg | Out-Null
$propio = Invoke-RestMethod -Uri "http://127.0.0.1:5001/api/expediente/101" -Method Get -WebSession $sesionSeg
Write-Host "  DESPUES (Propio 101): PERMITIDO -> $($propio | ConvertTo-Json -Compress)" -ForegroundColor Green
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:5001/api/expediente/102" -Method Get -WebSession $sesionSeg | Out-Null
} catch {
    Write-Host "  DESPUES (Ajeno 102) : BLOQUEADO (403) -> $($_.Exception.Message)" -ForegroundColor Green
}

Write-Host "`n[4] LOGS DE SEGURIDAD GENERADOS (Actividad 5 - flask_security.log):" -ForegroundColor Cyan
Get-Content "C:\ProyectoClinica\lab_flask\flask_security.log" -Tail 10
