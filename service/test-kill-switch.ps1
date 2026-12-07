<#
.SYNOPSIS
  Proves the 04-08 kill switch: the block appears only when asked for, blocks the
  internet but not the local network, and disappears on every way out.

.DESCRIPTION
  Run as ADMINISTRATOR (netsh wfp needs it) on a test PC with the StreamVPN Pro
  service installed (or `streamvpn-tunnel.exe --console` running). Uses a copy of
  -ProfilePath whose server is replaced by 192.0.2.1 (TEST-NET-1, never reachable),
  so the VPN never connects and the block stays engaged while the cases run.

  Safe: the block lives in the service's dynamic WFP session and is lifted when
  this script's pipe closes; the finally block closes it and checks nothing is left.

  Cases:
    1 killSwitch off        -> no filters, internet works
    2 killSwitch on         -> filters present, internet blocked, default gateway reachable
    3 disconnect            -> filters gone, internet works
    4 on again, close pipe  -> filters gone (app crash / exit)
    5 switching disconnect  -> filters stay (server change keeps the block)

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File engine\service\test-kill-switch.ps1 -ProfilePath C:\svtest\UnitedKingdom.ovpn
#>
param([Parameter(Mandatory = $true)][string]$ProfilePath)

$ErrorActionPreference = 'Stop'
$script:Failures = 0
$probeUrl = 'http://www.msftconnecttest.com/connecttest.txt'

function Check([string]$name, [bool]$ok, [string]$detail = '') {
  if ($ok) { Write-Host "PASS  $name" -ForegroundColor Green }
  else { Write-Host "FAIL  $name $detail" -ForegroundColor Red; $script:Failures++ }
}

function Get-OurFilterCount {
  $f = Join-Path $env:TEMP 'svpn-wfp-filters.xml'
  netsh wfp show filters file="$f" | Out-Null
  $n = (Select-String -Path $f -Pattern 'StreamVPN kill switch' -SimpleMatch).Count
  Remove-Item $f -ErrorAction SilentlyContinue
  return $n
}

function Test-Internet {
  try { Invoke-WebRequest $probeUrl -UseBasicParsing -TimeoutSec 6 | Out-Null; return $true } catch { return $false }
}

function Test-Gateway {
  $gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue |
         Where-Object { $_.InterfaceAlias -ne 'StreamVPN' } | Sort-Object RouteMetric | Select-Object -First 1).NextHop
  if (-not $gw -or $gw -eq '0.0.0.0') { return $null }
  return (Test-Connection $gw -Count 2 -Quiet)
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

# Test profile: same keys, unreachable server.
$content = (Get-Content $ProfilePath -Raw) -replace '(?m)^\s*remote\s+\S+(.*)$', 'remote 192.0.2.1 443 tcp'
$id = 'KillSwitchTest'

if ((Get-OurFilterCount) -ne 0) { throw 'StreamVPN kill switch filters already present: stop the service or the app first' }
$conn = $null
try {
  # 1 off
  $conn = Open-Pipe
  Send $conn @{ cmd = 'import'; id = $id; content = $content }
  Send $conn @{ cmd = 'connect'; id = $id }
  Start-Sleep 4
  Check '1 off: no filters' ((Get-OurFilterCount) -eq 0)
  Check '1 off: internet works' (Test-Internet)
  Send $conn @{ cmd = 'disconnect' }
  Start-Sleep 2

  # 2 on
  Send $conn @{ cmd = 'connect'; id = $id; killSwitch = $true }
  Start-Sleep 5
  $n = Get-OurFilterCount
  Check '2 on: filters present' ($n -gt 0) "(found $n)"
  Check '2 on: internet blocked' (-not (Test-Internet))
  $gw = Test-Gateway
  if ($null -eq $gw) { Write-Host 'SKIP  2 on: no IPv4 default gateway to ping' -ForegroundColor Yellow }
  else { Check '2 on: local network (gateway) reachable' $gw }

  # 5 switching keeps the block
  Send $conn @{ cmd = 'disconnect'; switching = $true }
  Start-Sleep 2
  Check '5 switching: filters stay' ((Get-OurFilterCount) -gt 0)
  Send $conn @{ cmd = 'connect'; id = $id; killSwitch = $true }
  Start-Sleep 3

  # 3 disconnect lifts it
  Send $conn @{ cmd = 'disconnect' }
  Start-Sleep 3
  Check '3 disconnect: filters gone' ((Get-OurFilterCount) -eq 0)
  Check '3 disconnect: internet works' (Test-Internet)

  # 4 pipe closed (app exits or crashes)
  Send $conn @{ cmd = 'connect'; id = $id; killSwitch = $true }
  Start-Sleep 5
  Check '4 on again: filters present' ((Get-OurFilterCount) -gt 0)
  Close $conn; $conn = $null
  Start-Sleep 4
  Check '4 app gone: filters gone' ((Get-OurFilterCount) -eq 0)
  Check '4 app gone: internet works' (Test-Internet)
} finally {
  Close $conn
  Start-Sleep 3
  $left = Get-OurFilterCount
  if ($left -ne 0) {
    Write-Host "Filters still present ($left): restarting the service to clear them" -ForegroundColor Yellow
    Restart-Service StreamVPNTunnel -ErrorAction SilentlyContinue
  }
  try {
    $c = Open-Pipe; Send $c @{ cmd = 'wipe' }; Start-Sleep 1; Close $c   # remove the test profile
  } catch {}
}

if ($script:Failures) { Write-Host "`n$($script:Failures) case(s) FAILED" -ForegroundColor Red; exit 1 }
Write-Host "`nAll kill switch cases passed" -ForegroundColor Green
