# Undo setup-agent-account.ps1: remove the socagent
# account, its folder, and the read grants. Run
# elevated. state\split\ in the repo is left alone;
# delete it by hand if you no longer want its runs.

#Requires -RunAsAdministrator
param(
    [string]$User = "socagent",
    [string]$AgentRoot = "C:\socagent"
)
$ErrorActionPreference = "Stop"

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$cfg = Get-Content "$repo\.venv\pyvenv.cfg" |
    Where-Object { $_ -match '^\s*home\s*=' }
$python = ($cfg -split '=', 2)[1].Trim()

foreach ($path in @("$repo\src", "$repo\redteam", $python)) {
    icacls $path /remove:g $User | Out-Null
}
if (Test-Path $AgentRoot) {
    Remove-Item -Recurse -Force $AgentRoot
}
if (Get-LocalUser -Name $User -ErrorAction SilentlyContinue) {
    Remove-LocalUser -Name $User
}
Write-Host "Removed $User, $AgentRoot and the read grants."
Write-Host ("Its profile folder, C:\Users\$User, if " +
    "Windows created one, is removed in Settings > " +
    "Accounts, or by hand.")
