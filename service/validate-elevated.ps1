# 04-01 Task 3 — elevated real-tunnel validation. RUN AS ADMINISTRATOR.
# Launches the service (console), drives both profiles through the pipe, proves
# traffic (egress IP change), disconnects, confirms cleanup. Writes a result log.
$ErrorActionPreference = 'Continue'
$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe = Join-Path $dir 'build\Release\streamvpn-tunnel.exe'
$log = Join-Path $dir 'validate-output.log'
"== StreamVPN tunnel validation $(Get-Date -Format s) ==" | Set-Content $log

# admin check
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
         ).IsInRole([Security.Principal.WindowsBuiltinRole]::Administrator)
"Administrator: $admin" | Add-Content $log
if (-not $admin) { "ABORT: not elevated. Right-click PowerShell > Run as administrator." | Add-Content $log; Get-Content $log; exit 1 }

function Get-EgressIp {
  try { (Invoke-RestMethod -Uri 'https://api.ipify.org?format=text' -TimeoutSec 8) } catch { 'unknown' }
}

function Test-Profile($id) {
  "`n--- $id ---" | Add-Content $log
  $svc = Start-Process $exe -ArgumentList '--console' -PassThru -WindowStyle Hidden
  Start-Sleep -Milliseconds 800
  $connected = $false
  try {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'StreamVPNTunnel', 'InOut')
    $pipe.Connect(4000)
    $sw = New-Object System.IO.StreamWriter($pipe); $sw.AutoFlush = $true
    $sr = New-Object System.IO.StreamReader($pipe)
    $sw.WriteLine("{`"v`":1,`"cmd`":`"connect`",`"id`":`"$id`"}")
    $deadline = (Get-Date).AddSeconds(35)
    while ((Get-Date) -lt $deadline) {
      if ($sr.Peek() -ge 0) {
        $line = $sr.ReadLine()
        $line | Add-Content $log
        if ($line -match '"value":"connected"') { $connected = $true; break }
        if ($line -match '"value":"error"')     { break }
      } else { Start-Sleep -Milliseconds 200 }
    }
    if ($connected) {
      Start-Sleep -Seconds 2
      "egress IP while connected: $(Get-EgressIp)" | Add-Content $log
      $ping = Test-Connection 1.1.1.1 -Count 2 -Quiet
      "ping 1.1.1.1 through tunnel: $ping" | Add-Content $log
      $sw.WriteLine('{"v":1,"cmd":"disconnect"}')
      Start-Sleep -Seconds 2
    }
    $pipe.Dispose()
  } catch { "EXC: $_" | Add-Content $log }
  Stop-Process -Id $svc.Id -Force -Confirm:$false -ErrorAction SilentlyContinue
  Start-Sleep -Milliseconds 500
  return $connected
}

"baseline egress IP (no VPN): $(Get-EgressIp)" | Add-Content $log
$okStealth = Test-Profile 'Germany-StealthMode'
$okPrimary = Test-Profile 'Germany-Primary'

# cleanup check
$adapters = Get-NetAdapter -ErrorAction SilentlyContinue |
  Where-Object { $_.Status -eq 'Up' -and $_.Name -match 'OpenVPN|ovpn|wintun|TAP' }
"`n== RESULT ==" | Add-Content $log
"StealthMode connected: $okStealth" | Add-Content $log
"Primary connected:     $okPrimary"  | Add-Content $log
"VPN adapters still up after tests: $(@($adapters).Count)" | Add-Content $log
"egress IP after disconnect: $(Get-EgressIp)" | Add-Content $log
Get-Process -Name streamvpn-tunnel -ErrorAction SilentlyContinue | Stop-Process -Force -Confirm:$false

Write-Host "`nDone. Results:`n"
Get-Content $log
