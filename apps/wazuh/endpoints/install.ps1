# Installe les scripts de reponse active de Tower sur un poste Windows ou l'agent Wazuh est deja installe.
#   powershell -ExecutionPolicy Bypass -File install.ps1     (console administrateur)
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$bin = "${env:ProgramFiles(x86)}\ossec-agent\active-response\bin"
if (-not (Test-Path $bin)) { throw "agent Wazuh absent ($bin)" }
Copy-Item "$PSScriptRoot\active-response\windows\tower-ar.ps1" $bin -Force
foreach ($a in 'isolate', 'release', 'kill', 'unblock') {
  # l'agent est en 32 bits : Sysnative donne le PowerShell 64 bits
  Set-Content -Encoding ascii "$bin\tower-$a.cmd" @(
    '@echo off', 'set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"',
    'if not exist "%PS%" set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"',
    ('"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0tower-ar.ps1" ' + $a))
}
"scripts Tower installes dans $bin"
