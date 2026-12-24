# Secondary-network verification suite for AegisGate public endpoints.
# Run from a different network (e.g. mobile hotspot) to separate client ISP drops from EC2 issues.
# Bypasses configured HTTP proxies for direct network testing and includes CORS checks in exit code.
# Usage: powershell -ExecutionPolicy Bypass -File scripts/verify-external-endpoints.ps1

param(
  [int]$Iterations = 5,
  [int]$DelaySeconds = 2,
  [int]$TimeoutSeconds = 10
)

$ErrorActionPreference = 'Continue'
$targets = @(
  @{ name = 'dashboard_root';    url = 'https://52.66.255.10/';                          expect = 200 },
  @{ name = 'dashboard_healthz'; url = 'https://52.66.255.10/healthz';                   expect = 200 },
  @{ name = 'gateway_livez';     url = 'https://52.66.255.10:8443/livez';                expect = 200 },
  @{ name = 'gateway_readyz';    url = 'https://52.66.255.10:8443/readyz';               expect = 200 },
  @{ name = 'gateway_anon_401';  url = 'https://52.66.255.10:8443/api/v1/admin/metrics'; expect = 401 }
)

$pass = 0
$fail = 0
$startUtc = (Get-Date).ToUniversalTime().ToString('o')
Write-Host "=== AegisGate Secondary-Network Check (start=$startUtc, proxy=bypassed) ==="

for ($i = 1; $i -le $Iterations; $i++) {
  foreach ($t in $targets) {
    $now = (Get-Date).ToUniversalTime().ToString('HH:mm:ssZ')
    $raw = curl.exe --noproxy '*' -sS -o NUL --connect-timeout $TimeoutSeconds --max-time ($TimeoutSeconds + 2) `
      -w "%{http_code}|%{ssl_verify_result}|%{time_connect}|%{time_appconnect}|%{time_total}" $t.url 2>&1
    $rc = $LASTEXITCODE
    $parts = ($raw -split '\|')
    $code = if ($parts.Length -ge 1) { $parts[0] } else { '000' }
    $ssl  = if ($parts.Length -ge 2) { $parts[1] } else { 'err' }
    $ok = ($rc -eq 0 -and $code -eq [string]$t.expect -and $ssl -eq '0')
    if ($ok) { $pass++ } else { $fail++ }
    $status = if ($ok) { 'PASS' } else { 'FAIL' }
    Write-Host "[$now] iter=$i $status $($t.name) rc=$rc expect=$($t.expect) raw=$raw"
  }
  if ($i -lt $Iterations) { Start-Sleep -Seconds $DelaySeconds }
}

Write-Host "=== CORS Pre-flight Check (direct, proxy bypassed) ==="
$corsAllowRaw = curl.exe --noproxy '*' -sS -D - -o NUL -X OPTIONS --connect-timeout $TimeoutSeconds --max-time ($TimeoutSeconds + 2) `
  -H "Origin: https://52.66.255.10" -H "Access-Control-Request-Method: POST" `
  "https://52.66.255.10:8443/api/v1/auth/login" 2>&1
$corsAllowRc = $LASTEXITCODE
$corsAllowStatus = ($corsAllowRaw | Select-String -Pattern "^HTTP/\S+\s+(\d+)" | Select-Object -First 1)
$corsAllowOrigin = ($corsAllowRaw | Select-String -Pattern "(?i)^access-control-allow-origin:\s*(\S+)" | Select-Object -First 1)
$corsAllowOk = (
  $corsAllowRc -eq 0 -and
  $corsAllowStatus -and $corsAllowStatus.Matches[0].Groups[1].Value -eq '204' -and
  $corsAllowOrigin -and $corsAllowOrigin.Matches[0].Groups[1].Value.Trim() -eq 'https://52.66.255.10'
)
if ($corsAllowOk) { $pass++; Write-Host "PASS cors_allow: $($corsAllowStatus.Line.Trim()) | $($corsAllowOrigin.Line.Trim())" }
else { $fail++; Write-Host "FAIL cors_allow: rc=$corsAllowRc status=$($corsAllowStatus.Line) origin=$($corsAllowOrigin.Line)" }

$corsDenyRaw = curl.exe --noproxy '*' -sS -D - -o NUL -X OPTIONS --connect-timeout $TimeoutSeconds --max-time ($TimeoutSeconds + 2) `
  -H "Origin: https://evil.example.test" -H "Access-Control-Request-Method: POST" `
  "https://52.66.255.10:8443/api/v1/auth/login" 2>&1
$corsDenyRc = $LASTEXITCODE
$corsDenyStatus = ($corsDenyRaw | Select-String -Pattern "^HTTP/\S+\s+(\d+)" | Select-Object -First 1)
$corsDenyOrigin = ($corsDenyRaw | Select-String -Pattern "(?i)^access-control-allow-origin:" | Select-Object -First 1)
$corsDenyOk = (
  $corsDenyRc -eq 0 -and
  $corsDenyStatus -and
  -not $corsDenyOrigin
)
if ($corsDenyOk) { $pass++; Write-Host "PASS cors_deny: $($corsDenyStatus.Line.Trim()) | no Access-Control-Allow-Origin" }
else { $fail++; Write-Host "FAIL cors_deny: rc=$corsDenyRc status=$($corsDenyStatus.Line) leakedOrigin=$($corsDenyOrigin.Line)" }

Write-Host "=== Summary: pass=$pass fail=$fail total=$($pass + $fail) ==="
if ($fail -gt 0) { exit 1 } else { exit 0 }
