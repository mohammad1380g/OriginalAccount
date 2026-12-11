$ErrorActionPreference='Stop'
$admin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if(-not $admin){throw 'Right-click Recover-Network.cmd and select Run as administrator.'}
$expected=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'engine\sing-box.exe'))
Get-CimInstance Win32_Process -Filter "Name='sing-box.exe'" | Where-Object { $_.ExecutablePath -and [IO.Path]::GetFullPath($_.ExecutablePath) -eq $expected } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
& (Join-Path $PSScriptRoot 'Network.ps1') -Mode Restore
