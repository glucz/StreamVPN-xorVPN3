<#
.SYNOPSIS
  Proves the kill switch (04-08, armed at the first success since 04-11): a failed
  first attempt never blocks; a real connection arms the block; the block stays
  across a server change; every way out lifts it.

.DESCRIPTION
  Run as ADMINISTRATOR (netsh wfp needs it) on a test PC with the StreamVPN Pro
  service installed (or `streamvpn-tunnel.exe --console` running).

  -ProfilePath is a real profile (from the app's bundle). Two copies are imported:
    KillSwitchDead  server replaced by 192.0.2.1 (TEST-NET-1, never reachable)
    KillSwitchReal  the profile as is (must be able to connect from this PC)
  -NoRealConnect skips the cases that need a real connection (reported SKIPPED,
  never a silent pass).

  Safe: the block lives in the service's dynamic WFP session and is lifted when
  this script's pipe closes; the finally block closes it and checks nothing is left.

  Cases:
    1 killSwitch off, dead server      -> no filters, internet works
    2 killSwitch on, dead server       -> no filters during or after the failed attempt (04-11)
    3 killSwitch on, real server       -> filters appear at the first connection, internet works (tunnel)
    4 switching disconnect + reconnect -> filters stay; the server name is looked up directly
                                          from the service while blocked (04-11); reconnects
    5 disconnect                       -> filters gone, internet works
    6 armed again, close pipe          -> filters gone (app exit / crash)

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File engine\service\test-kill-switch.ps1 -ProfilePath C:\svtest\UnitedKingdom.ovpn
#>
param(
  [Parameter(Mandatory = $true)][string]$ProfilePath,
  [switch]$NoRealConnect
)

$ErrorActionPreference = 'Stop'
$script:Failures = 0
$probeUrl = 'http://www.msftconnecttest.com/connecttest.txt'
$auditLog = Join-Path ${env:ProgramFiles} 'StreamVPN\service\audit.log'

function Check([string]$name, [bool]$ok, [string]$detail = '') {
  if ($ok) { Write-Host "PASS  $name" -ForegroundColor Green }
  else { Write-Host "FAIL  $name $detail" -ForegroundColor Red; $script:Failures++ }
}
function Skip([string]$name, [string]$why) { Write-Host "SKIP  $name ($why)" -ForegroundColor Yellow }

function Get-OurFilterCount {
  $f = Join-Path $env:TEMP 'svpn-wfp-filters.xml'
  netsh wfp show filters file="$f" | Out-Null
  $n = (Select-String -Path $f -Pattern 'StreamVPN kill switch' -SimpleMatch).Count
  Remove-Item $f -ErrorAction SilentlyContinue
  return $n
}

# Polls until $cond is true or $seconds pass. Returns the final result.
function Wait-For([scriptblock]$cond, [int]$seconds) {
  $until = (Get-Date).AddSeconds($seconds)
  do {
    if (& $cond) { return $true }
    Start-Sleep -Milliseconds 700
  } while ((Get-Date) -lt $until)
  return [bool](& $cond)
}

function Test-Internet {
  try { Invoke-WebRequest $probeUrl -UseBasicParsing -TimeoutSec 6 | Out-Null; return $true } catch { return $false }
}

function Open-Pipe {
  $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'StreamVPNTunnel', [System.IO.Pipes.PipeDirection]::InOut)
  $p.Connect(5000)
  $w = New-Object System.IO.StreamWriter($p, (New-Object System.Text.UTF8Encoding($false)))
  $w.AutoFlush = $true
  [pscustomobject]@{ Pipe = $p; Writer = $w }
}
function Send($c, [hashtable]$msg) { $c.Writer.WriteLine(($msg + @{ v = 1 } | ConvertTo-Json -Compress)) }
function Close($c) { if ($c) { $c.Writer.Dispose(); $c.Pipe.Dispose() } }

$real = Get-Content $ProfilePath -Raw
$dead = $real -replace '(?m)^\s*remote\s+\S+(.*)$', 'remote 192.0.2.1 443 tcp'
$realHasName = [bool]($real -match '(?m)^\s*remote\s+[A-Za-z][^\s]*')

if ((Get-OurFilterCount) -ne 0) { throw 'StreamVPN kill switch filters already present: stop the service or the app first' }
$conn = $null
try {
  $conn = Open-Pipe
  Send $conn @{ cmd = 'import'; id = 'KillSwitchDead'; content = $dead }
  Send $conn @{ cmd = 'import'; id = 'KillSwitchReal'; content = $real }

  # 1 off
  Send $conn @{ cmd = 'connect'; id = 'KillSwitchDead' }
  Start-Sleep 4
  Check '1 off: no filters' ((Get-OurFilterCount) -eq 0)
  Check '1 off: internet works' (Test-Internet)
  Send $conn @{ cmd = 'disconnect' }
  Start-Sleep 2

  # 2 on, the first attempt fails: never blocks (04-11)
  Send $conn @{ cmd = 'connect'; id = 'KillSwitchDead'; killSwitch = $true }
  Start-Sleep 5
  Check '2 on, attempt running: no filters' ((Get-OurFilterCount) -eq 0)
  Check '2 on, attempt running: internet works' (Test-Internet)
  Write-Host '      waiting for the attempt to fail (about 30 s)...'
  Start-Sleep 32
  Check '2 on, attempt failed: no filters' ((Get-OurFilterCount) -eq 0)
  Check '2 on, attempt failed: internet works' (Test-Internet)
  Send $conn @{ cmd = 'disconnect' }
  Start-Sleep 2

  if ($NoRealConnect) {
    foreach ($n in '3 armed at first connection', '4 switch keeps the block + direct lookup', '5 disconnect lifts', '6 app gone lifts') {
      Skip $n '-NoRealConnect'
    }
  } else {
    # 3 on, real server: armed at the first connection
    Send $conn @{ cmd = 'connect'; id = 'KillSwitchReal'; killSwitch = $true }
    Check '3 real: filters appear at the first connection' (Wait-For { (Get-OurFilterCount) -gt 0 } 25)
    Check '3 real: internet works through the tunnel' (Wait-For { Test-Internet } 15)

    # 4 server change: the block stays; the name is looked up from the service
    $mark = if (Test-Path $auditLog) { (Get-Content $auditLog).Count } else { 0 }
    Send $conn @{ cmd = 'disconnect'; switching = $true }
    Start-Sleep 2
    Check '4 switching: filters stay' ((Get-OurFilterCount) -gt 0)
    Check '4 switching: internet blocked (tunnel down)' (-not (Test-Internet))
    Send $conn @{ cmd = 'connect'; id = 'KillSwitchReal'; killSwitch = $true }
    Check '4 switching: reconnects under the block' (Wait-For { Test-Internet } 30)
    Check '4 switching: filters still there' ((Get-OurFilterCount) -gt 0)
    if (-not $realHasName) {
      Skip '4 direct lookup in audit.log' 'the profile uses an IP address, nothing to look up'
    } elseif (-not (Test-Path $auditLog)) {
      Skip '4 direct lookup in audit.log' "no $auditLog (console mode?)"
    } else {
      $new = Get-Content $auditLog | Select-Object -Skip $mark
      Check '4 direct lookup in audit.log' ([bool]($new -match 'lookup \S+ direct: \d+ address')) ($new -join ' | ')
    }

    # 5 disconnect lifts it
    Send $conn @{ cmd = 'disconnect' }
    Start-Sleep 3
    Check '5 disconnect: filters gone' ((Get-OurFilterCount) -eq 0)
    Check '5 disconnect: internet works' (Test-Internet)

    # 6 armed again, then the pipe closes (app exits or crashes)
    Send $conn @{ cmd = 'connect'; id = 'KillSwitchReal'; killSwitch = $true }
    Check '6 armed again: filters present' (Wait-For { (Get-OurFilterCount) -gt 0 } 25)
    Close $conn; $conn = $null
    Start-Sleep 4
    Check '6 app gone: filters gone' ((Get-OurFilterCount) -eq 0)
    Check '6 app gone: internet works' (Test-Internet)
  }
} finally {
  Close $conn
  Start-Sleep 3
  $left = Get-OurFilterCount
  if ($left -ne 0) {
    Write-Host "Filters still present ($left): restarting the service to clear them" -ForegroundColor Yellow
    Restart-Service StreamVPNTunnel -ErrorAction SilentlyContinue
  }
  try {
    $c = Open-Pipe; Send $c @{ cmd = 'wipe' }; Start-Sleep 1; Close $c   # remove the test profiles
  } catch {}
}

if ($script:Failures) { Write-Host "`n$($script:Failures) case(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host "`nAll kill switch cases passed" -ForegroundColor Green
