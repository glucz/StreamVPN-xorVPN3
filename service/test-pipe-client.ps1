# Dev-only IPC smoke test for streamvpn-tunnel --console.
# Exercises happy path + the audit-mandated security rejections.
param([int]$WaitMs = 2500)

function Send-Cmd([string]$json, [int]$readMs = 800) {
  $pipe = New-Object System.IO.Pipes.NamedPipeClientStream('.', 'StreamVPNTunnel',
            [System.IO.Pipes.PipeDirection]::InOut)
  $pipe.Connect(3000)
  $sw = New-Object System.IO.StreamWriter($pipe); $sw.AutoFlush = $true
  $sr = New-Object System.IO.StreamReader($pipe)
  $sw.WriteLine($json)
  Start-Sleep -Milliseconds $readMs
  $out = @()
  while ($pipe.IsConnected -and $sr.Peek() -ge 0) { $out += $sr.ReadLine() }
  $pipe.Dispose()
  return $out
}

Write-Host "== connect Germany-StealthMode (valid) =="
Send-Cmd '{"v":1,"cmd":"connect","id":"Germany-StealthMode"}' $WaitMs | ForEach-Object { Write-Host "  $_" }

Write-Host "== reject: traversal id =="
Send-Cmd '{"v":1,"cmd":"connect","id":"..\\..\\windows\\system32\\x"}' | ForEach-Object { Write-Host "  $_" }

Write-Host "== reject: dangerous directive (Evil.ovpn has up + script-security) =="
Send-Cmd '{"v":1,"cmd":"connect","id":"Evil"}' | ForEach-Object { Write-Host "  $_" }

Write-Host "== reject: bad protocol version =="
Send-Cmd '{"v":99,"cmd":"status"}' | ForEach-Object { Write-Host "  $_" }

Write-Host "== reject: unknown command =="
Send-Cmd '{"v":1,"cmd":"sudo"}' | ForEach-Object { Write-Host "  $_" }
