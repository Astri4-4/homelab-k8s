# Reponse active manuelle de Tower, Windows (pare-feu Defender). Appele par tower-<action>.cmd (install.ps1).
# ASCII volontaire : PowerShell 5.1 lit un .ps1 sans BOM dans la page de code du systeme.
#   isolate : regles de blocage sur tout sauf le manager, le DNS et le transport WireGuard ; expire seul apres 8 h
#   release / kill (PID ou nom) / unblock (IP bloquee par netsh.exe)
# Entree : une ligne JSON de wazuh-execd ; l'argument eventuel est parameters.extra_args[0].
param([Parameter(Mandatory)][ValidateSet('isolate','release','kill','unblock')][string]$Action, [switch]$Expire, [switch]$DryRun)
$ErrorActionPreference = 'Stop'
$Ossec = Split-Path (Split-Path $PSScriptRoot)
$Dns = '192.168.10.1'; $Hours = 8; $Group = 'Tower isolation'; $Task = 'TowerIsolationExpire'
function Write-Log($m) { $l = "$(Get-Date -Format 'yyyy/MM/dd HH:mm:ss') tower-${Action}: $m"; if ($DryRun) { $l } else { Add-Content -Path "$Ossec\active-response\active-responses.log" -Value $l } }

function ConvertTo-UInt([string]$ip) { $b = ([Net.IPAddress]$ip).GetAddressBytes(); [Array]::Reverse($b); [BitConverter]::ToUInt32($b, 0) }
function ConvertFrom-UInt([uint32]$n) { $b = [BitConverter]::GetBytes($n); [Array]::Reverse($b); ([Net.IPAddress]$b).ToString() }
# Une regle de blocage gagne toujours sur une regle d'autorisation : on bloque donc le complement des IP a garder.
function Get-Complement([string[]]$Keep) {
  $from = [uint64](ConvertTo-UInt '1.0.0.0'); $end = [uint64](ConvertTo-UInt '255.255.255.254')
  foreach ($k in ($Keep | ForEach-Object { [uint64](ConvertTo-UInt $_) } | Sort-Object -Unique)) {
    if ($k -gt $from) { "$(ConvertFrom-UInt $from)-$(ConvertFrom-UInt ($k - 1))" }
    if ($k -ge $from) { $from = $k + 1 }
  }
  if ($from -le $end) { "$(ConvertFrom-UInt $from)-$(ConvertFrom-UInt $end)" }
}
# tous les ports sauf ceux donnes
function Get-PortComplement([int[]]$Keep) {
  $from = 1
  foreach ($p in ($Keep | Sort-Object -Unique)) { if ($p -gt $from) { "$from-$($p - 1)" }; $from = $p + 1 }
  if ($from -le 65535) { "$from-65535" }
}

function Invoke-Release {
  Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
  Write-Log 'released'
}

function Invoke-Isolate {
  $mgr = @(([xml]("<r>" + (Get-Content "$Ossec\ossec.conf" -Raw) + "</r>")).SelectNodes('//client/server/address') | ForEach-Object { $_.InnerText.Trim() } | ForEach-Object {
      if ($_ -match '^[\d.]+$') { $_ } else { [Net.Dns]::GetHostAddresses($_) | Where-Object AddressFamily -eq 'InterNetwork' | ForEach-Object { $_.ToString() } } } | Sort-Object -Unique)
  # sans IP de manager connue on n'isole pas : le poste ne pourrait plus recevoir "release"
  if (-not $mgr) { throw 'manager address not resolved, not isolating' }
  # poste relie par WireGuard : garder le tunnel, sinon le manager devient injoignable (le contenu du tunnel reste filtre)
  $wg = @{}; $exe = "$env:ProgramFiles\WireGuard\wg.exe"
  if (Test-Path $exe) { foreach ($l in (& $exe show all endpoints)) { if ($l -match '\s(\d+\.\d+\.\d+\.\d+):(\d+)\s*$') { $wg[$Matches[1]] = @($wg[$Matches[1]]) + [int]$Matches[2] | Where-Object { $_ } } } }
  $keep = @($mgr) + $Dns + @($wg.Keys)
  $rules = @(@{ Name = 'all IPv4'; RemoteAddress = @(Get-Complement $keep) }, @{ Name = 'all IPv6'; RemoteAddress = @('2000::/3', 'fc00::/7', 'fe80::/10') })
  # IP gardees : seulement les ports utiles
  foreach ($ip in ($keep | Sort-Object -Unique)) {
    $tcp = @(); $udp = @()
    if ($mgr -contains $ip) { $tcp += 1514, 1515 }
    if ($ip -eq $Dns) { $tcp += 53; $udp += 53, 67 }
    if ($wg.ContainsKey($ip)) { $udp += $wg[$ip] }
    $rules += @{ Name = "$ip tcp"; RemoteAddress = @($ip); Protocol = 'TCP'; RemotePort = @(Get-PortComplement $tcp) }
    $rules += @{ Name = "$ip udp"; RemoteAddress = @($ip); Protocol = 'UDP'; RemotePort = @(Get-PortComplement $udp) }
  }
  if ($DryRun) { $rules | ForEach-Object { "$($_.Name): $($_.RemoteAddress -join ', ') $($_.Protocol) $($_.RemotePort -join ', ')" }; return }
  # l'echeance d'abord : si elle ne peut pas etre posee, on n'isole pas
  $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" release -Expire"
  $t = New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours($Hours)
  $s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
  Register-ScheduledTask -TaskName $Task -Action $a -Trigger $t -Settings $s -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
  Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Remove-NetFirewallRule
  try {
    foreach ($r in $rules) { foreach ($d in 'Outbound', 'Inbound') {
      $p = @{ DisplayName = "Tower isolation: $($r.Name) $d"; Group = $Group; Direction = $d; Action = 'Block'; Profile = 'Any'; RemoteAddress = $r.RemoteAddress }
      if ($r.Protocol) { $p.Protocol = $r.Protocol; $p.RemotePort = $r.RemotePort }
      New-NetFirewallRule @p | Out-Null } }
  } catch { Invoke-Release; throw }
  Write-Log "isolated for $Hours h, manager $($mgr -join ', ') still reachable"
}

function Invoke-Kill([string]$x) {
  $protected = '^(wazuh.*|ossec.*|System|Idle|Registry|smss|csrss|wininit|winlogon|services|lsass|svchost|MsMpEng)$'
  if ($x -match '^\d{1,9}$') { if ([int]$x -le 4) { throw "PID $x refused" }; $p = @(Get-Process -Id ([int]$x)) }
  elseif ($x -match '^[\w.-]{1,64}$') { $n = $x -replace '\.exe$', ''; if ($n -match $protected) { throw "$n is protected" }; $p = @(Get-Process -Name $n) }
  else { throw 'invalid process' }
  foreach ($q in $p) { if ($q.ProcessName -match $protected) { throw "$($q.ProcessName) is protected" } }
  if ($DryRun) { "would kill $(($p | ForEach-Object { "$($_.ProcessName)/$($_.Id)" }) -join ', ')"; return }
  $p | Stop-Process -Force
  Write-Log "killed $x"
}

function Invoke-Unblock([string]$x) {
  $ip = $null; if (-not [Net.IPAddress]::TryParse($x, [ref]$ip) -or $x -notmatch '[.:]') { throw 'invalid IP' }
  # nom pose par netsh.exe de Wazuh
  $r = @(Get-NetFirewallRule -DisplayName 'WAZUH ACTIVE RESPONSE BLOCKED IP' -ErrorAction SilentlyContinue | Where-Object { @(($_ | Get-NetFirewallAddressFilter).RemoteAddress) -match "^$([regex]::Escape($ip.ToString()))(/|$)" })
  if ($DryRun) { "would remove $($r.Count) rules for $ip"; return }
  $r | Remove-NetFirewallRule
  Write-Log "unblocked $ip ($($r.Count) rules removed)"
}

try {
  $arg = ''; $cmd = 'add'
  if (-not $Expire) {
    $j = [Console]::In.ReadLine() | ConvertFrom-Json
    $cmd = $j.command; if ($j.parameters.extra_args) { $arg = [string]@($j.parameters.extra_args)[0] }
  }
  switch ($Action) {
    'isolate' { if ($cmd -eq 'delete') { Invoke-Release } else { Invoke-Isolate } }
    'release' { Invoke-Release }
    'kill'    { if ($cmd -ne 'delete') { Invoke-Kill $arg } }
    'unblock' { if ($cmd -ne 'delete') { Invoke-Unblock $arg } }
  }
} catch { Write-Log "ERROR $($_.Exception.Message)"; exit 1 }
