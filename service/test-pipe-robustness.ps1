<#
.SYNOPSIS
  Throws malformed and hostile input at the StreamVPN tunnel service pipe and
  checks that the service survives every case (plan 04-05, AC-3/AC-5/AC-6).

.DESCRIPTION
  Works against the installed service or `streamvpn-tunnel.exe --console`.
  Run as the interactive user (the pipe DACL admits interactive users).
  Prints PASS/FAIL per case and exits 1 if any case failed.

  Without -ProfilePath the session-lifecycle cases (rapid connect/disconnect,
  connect after error, two clients while connected) use a non-existent profile
  id and only prove input safety; with -ProfilePath they drive a real engine.

.PARAMETER ProfilePath
  Optional .ovpn to import (id = file name without extension) for the
  lifecycle cases. Not a secret store: the service keeps its own copy.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File engine\service\test-pipe-robustness.ps1
  powershell -ExecutionPolicy Bypass -File engine\service\test-pipe-robustness.ps1 -ProfilePath engine\test-profiles\Germany-Primary.ovpn
#>
param([string]$ProfilePath = '')

$ErrorActionPreference = 'Stop'
$PipeName = 'StreamVPNTunnel'
$script:Failures = 0

function Open-Pipe([int]$TimeoutMs = 3000) {
  $p = New-Object System.IO.Pipes.NamedPipeClientStream('.', $PipeName, [System.IO.Pipes.PipeDirection]::InOut, [System.IO.Pipes.PipeOptions]::Asynchronous)
  $p.Connect($TimeoutMs)
  $c = [pscustomobject]@{
    Pipe   = $p
    Reader = New-Object System.IO.StreamReader($p, (New-Object System.Text.UTF8Encoding($false)))
    Writer = New-Object System.IO.StreamWriter($p, (New-Object System.Text.UTF8Encoding($false)))
    Task   = $null
  }
  $c.Writer.AutoFlush = $true
  return $c
}

function Close-Pipe($c) { try { $c.Pipe.Dispose() } catch {} }

function Send-Raw($c, [string]$text) { $c.Writer.Write($text) }
function Send-Line($c, [string]$json) { $c.Writer.Write($json + "`n") }

# Next line or $null on timeout / closed pipe. Keeps a pending read across calls.
function Read-Line($c, [int]$TimeoutMs = 3000) {
  if ($null -eq $c.Task) { $c.Task = $c.Reader.ReadLineAsync() }
  try {
    if (-not $c.Task.Wait($TimeoutMs)) { return $null }
  } catch { $c.Task = $null; return $null }
  $line = $c.Task.Result
  $c.Task = $null
  return $line
}

# First line containing $pattern within $TimeoutMs (skips log lines), else $null.
function Wait-For($c, [string]$pattern, [int]$TimeoutMs = 5000) {
  $until = (Get-Date).AddMilliseconds($TimeoutMs)
  while ((Get-Date) -lt $until) {
    $left = [int]($until - (Get-Date)).TotalMilliseconds
    if ($left -le 0) { break }
    $l = Read-Line $c $left
    if ($null -eq $l) { return $null }
    if ($l -match $pattern) { return $l }
  }
  return $null
}

# A client that is actually being served (retries while the spare instance says
# "busy" because the previous client's session is still being torn down).
function Open-Served([int]$TimeoutMs = 15000) {
  $until = (Get-Date).AddMilliseconds($TimeoutMs)
  while ((Get-Date) -lt $until) {
    $c = Open-Pipe
    Send-Line $c '{"v":1,"cmd":"status"}'
    $l = Wait-For $c '"event":"status"' 3000
    if ($l -and $l -notmatch '"busy"') { return $c }
    Close-Pipe $c
    Start-Sleep -Milliseconds 300
  }
  throw 'service did not serve a client (busy or not running)'
}

# After every case: a fresh client gets a status reply.
function Assert-Alive([string]$case) {
  try {
    $c = Open-Served
    Close-Pipe $c
    return $true
  } catch {
    Write-Host "  service not answering after '$case': $_" -ForegroundColor Red
    return $false
  }
}

function Run-Case([string]$name, [scriptblock]$body) {
  $ok = $false
  try { $ok = [bool](& $body) } catch { Write-Host "  exception: $_" -ForegroundColor Yellow; $ok = $false }
  if ($ok) { $ok = Assert-Alive $name }
  if ($ok) { Write-Host "PASS  $name" -ForegroundColor Green }
  else { Write-Host "FAIL  $name" -ForegroundColor Red; $script:Failures++ }
}

# --- setup -------------------------------------------------------------------
$ProfileId = 'NoSuchProfile'
if ($ProfilePath) {
  $ProfileId = [System.IO.Path]::GetFileNameWithoutExtension($ProfilePath) -replace '[^A-Za-z0-9-]', ''
  $content = Get-Content -Raw -LiteralPath $ProfilePath
  $c = Open-Served
  Send-Line $c (@{ v = 1; cmd = 'import'; id = $ProfileId; content = $content } | ConvertTo-Json -Compress)
  $ack = Wait-For $c '"event":"(imported|status)"' 5000
  Close-Pipe $c
  if ($ack -notmatch '"imported"') { Write-Host "import failed: $ack" -ForegroundColor Red; exit 1 }
  Write-Host "imported profile id '$ProfileId'"
}
$connect = '{"v":1,"cmd":"connect","id":"' + $ProfileId + '"}'
$disconnect = '{"v":1,"cmd":"disconnect"}'

# --- cases -------------------------------------------------------------------
Run-Case 'malformed JSON' {
  $c = Open-Served
  Send-Line $c '{"v":1,"cmd":'
  $r = Wait-For $c 'malformed message'
  Close-Pipe $c
  $null -ne $r
}

Run-Case 'non-object JSON' {
  $c = Open-Served
  Send-Line $c '[1,2,3]'
  $r = Wait-For $c 'malformed message'
  Close-Pipe $c
  $null -ne $r
}

Run-Case '"v":"x" (wrong type)' {
  $c = Open-Served
  Send-Line $c '{"v":"x","cmd":"status"}'
  $r = Wait-For $c 'unsupported protocol version'
  Close-Pipe $c
  $null -ne $r
}

Run-Case '"id":5 (wrong type)' {
  $c = Open-Served
  Send-Line $c '{"v":1,"cmd":"connect","id":5}'
  $r = Wait-For $c 'malformed message'
  Close-Pipe $c
  $null -ne $r
}

Run-Case 'unknown command' {
  $c = Open-Served
  Send-Line $c '{"v":1,"cmd":"format-c"}'
  $r = Wait-For $c 'unknown command'
  Close-Pipe $c
  $null -ne $r
}

Run-Case '300 KiB line' {
  $c = Open-Served
  # Write asynchronously: the service stops reading at its 256 KiB cap, so a
  # synchronous write would block until the pipe breaks and miss the reply.
  $bytes = [System.Text.Encoding]::ASCII.GetBytes('{"v":1,"cmd":"' + ('A' * (300 * 1024)) + '"}' + "`n")
  $null = $c.Pipe.WriteAsync($bytes, 0, $bytes.Length)
  $r = Wait-For $c 'message too large' 5000
  Close-Pipe $c
  $null -ne $r
}

Run-Case 'stream without newline, then close' {
  $c = Open-Served
  Send-Raw $c ('x' * 8192)
  Start-Sleep -Milliseconds 200
  Close-Pipe $c
  $true
}

Run-Case 'connect + disconnect within 10 ms x50' {
  $c = Open-Served
  for ($i = 0; $i -lt 50; $i++) {
    Send-Line $c $connect
    Start-Sleep -Milliseconds 5
    Send-Line $c $disconnect
  }
  Send-Line $c '{"v":1,"cmd":"status"}'
  # Drain until the final status reply; the service must still answer.
  $r = Wait-For $c '"event":"status","value":"(disconnected|error)"' 60000
  Send-Line $c $disconnect
  Close-Pipe $c
  $null -ne $r
}

Run-Case 'connect after an error' {
  $c = Open-Served
  Send-Line $c '{"v":1,"cmd":"connect","id":"NoSuchProfile"}'
  $e = Wait-For $c '"value":"error"'
  Send-Line $c $connect
  Send-Line $c '{"v":1,"cmd":"status"}'
  $s = Wait-For $c '"event":"status"' 10000
  Send-Line $c $disconnect
  Close-Pipe $c
  ($null -ne $e) -and ($null -ne $s)
}

Run-Case 'second client while one is served gets "busy"' {
  $a = Open-Served
  if ($ProfilePath) { Send-Line $a $connect }
  $b = Open-Pipe
  $busy = Wait-For $b '"busy"' 5000
  Close-Pipe $b
  Send-Line $a '{"v":1,"cmd":"status"}'
  $aOk = Wait-For $a '"event":"status"' 5000
  Send-Line $a $disconnect
  Close-Pipe $a
  ($null -ne $busy) -and ($null -ne $aOk)
}

Run-Case 'client vanishes mid-connect' {
  $c = Open-Served
  Send-Line $c $connect
  Start-Sleep -Milliseconds 50
  Close-Pipe $c
  $true
}

Write-Host ''
if ($script:Failures -eq 0) { Write-Host 'ALL PASS' -ForegroundColor Green; exit 0 }
Write-Host "$script:Failures case(s) FAILED" -ForegroundColor Red
exit 1
