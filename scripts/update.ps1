<#
Updates an existing NetGuard install with freshly built files, keeping your allowed/blocked
lists and firewall rules. Run elevated from YOUR OWN account:
    powershell -ExecutionPolicy Bypass -File scripts\update.ps1
Steps: tests -> build -> copy to C:\ProgramData\NetGuard -> sign -> restart Gatekeeper ->
launch checks on -> tray app starts at logon.
#>
$ErrorActionPreference = 'Stop'
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'Run this from an elevated PowerShell (Run as administrator).'
}
$root = Split-Path $PSScriptRoot -Parent
$ng = 'C:\ProgramData\NetGuard'
if (-not (Test-Path "$ng\approved.json")) { throw "NetGuard is not installed in $ng - run scripts\install.ps1 first." }

'== tests'
foreach ($t in 'test-watcher.ps1', 'test-gate-rules.ps1') {
  $res = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root "tests\$t")
  if ($LASTEXITCODE) { $res | Select-String 'FAIL'; throw "$t failed - nothing was installed" }
  "$t : " + ($res | Select-Object -Last 1)
}

'== build'
& (Join-Path $PSScriptRoot 'build.ps1')

'== install files'
Get-Process NetGuardApp -ErrorAction SilentlyContinue | Stop-Process -Force
Stop-ScheduledTask -TaskName 'NetGuard Gatekeeper' -ErrorAction SilentlyContinue
Get-Process gatekeeper -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1
Copy-Item (Join-Path $PSScriptRoot 'watcher.ps1'), (Join-Path $PSScriptRoot 'netguard.ps1'), `
  (Join-Path $root 'build\gatekeeper.exe'), (Join-Path $root 'build\ngstub.exe'), (Join-Path $root 'build\NetGuardApp.exe') -Destination $ng -Force

'== sign'
& (Join-Path $PSScriptRoot 'sign.ps1') -Path $ng

'== start'
Start-ScheduledTask -TaskName 'NetGuard Gatekeeper'
& "$ng\netguard.ps1" gate on
# Tray app: starts at logon for this user (no admin rights needed to run it).
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'NetGuard' -Value "`"$ng\NetGuardApp.exe`""
Start-Sleep -Seconds 3
"gatekeeper running: $([bool](Get-Process gatekeeper -ErrorAction SilentlyContinue))"
'NetGuard updated. The tray app starts at your next logon (or run NetGuardApp.exe now).'
