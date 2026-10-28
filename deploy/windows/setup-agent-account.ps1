# Module 5, split mode: create the agent's own Windows
# account, once. Run in an elevated PowerShell (Run as
# administrator), from your own login.
#
#   .\deploy\windows\setup-agent-account.ps1
#
# What it does, and why:
#
# 1. Creates `socagent`, a standard local user (member
#    of Users, not of Administrators), with a password
#    you type. The agent runs under it. Your own
#    account is an administrator, so an agent running
#    as you could elevate; this one cannot.
# 2. Creates C:\socagent with explicit permissions, not
#    inherited ones. New folders under C:\ inherit
#    Modify for every authenticated user, which would
#    let the agent rewrite its own code. Here:
#      C:\socagent         you: full; socagent: read
#      C:\socagent\state   socagent: modify (its
#                          checkpoints, audit log, spans)
# 3. Grants socagent read on what it runs: the repo's
#    src\ and redteam\ (code only: not state\, not
#    .env, not the transcripts), and the folder of the
#    Python your .venv was built from, which is under
#    your profile.
#
# It does not grant socagent anything under state\,
# where the broker's key, the human keys, the ledger
# and the witness live. That is the boundary.
#
# Undo with remove-agent-account.ps1.

#Requires -RunAsAdministrator
param(
    [string]$User = "socagent",
    [string]$AgentRoot = "C:\socagent"
)
$ErrorActionPreference = "Stop"

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$owner = $env:USERNAME
$cfg = Get-Content "$repo\.venv\pyvenv.cfg" |
    Where-Object { $_ -match '^\s*home\s*=' }
$python = ($cfg -split '=', 2)[1].Trim()

# Well-known SIDs, so the script works whatever the
# Windows display language (Administradores, ...).
$System = "*S-1-5-18"
$Admins = "*S-1-5-32-544"
$Users = "S-1-5-32-545"

# 1. The account
if (Get-LocalUser -Name $User -ErrorAction SilentlyContinue) {
    Write-Host "Account $User exists; leaving it as is."
} else {
    $password = Read-Host `
        "Password for the new standard account $User" `
        -AsSecureString
    New-LocalUser -Name $User -Password $password `
        -PasswordNeverExpires -AccountNeverExpires `
        -Description "security-for-agents: the agent" |
        Out-Null
    Add-LocalGroupMember -SID $Users -Member $User
    Write-Host "Created standard account $User."
}
$isAdmin = Get-LocalGroupMember -SID "S-1-5-32-544" |
    Where-Object { $_.Name -like "*\$User" }
if ($isAdmin) {
    throw "$User is an administrator. It must not be."
}

# 2. The agent's folder
New-Item -ItemType Directory -Force `
    "$AgentRoot\state\keys" | Out-Null
icacls $AgentRoot /inheritance:r /grant:r `
    "${System}:(OI)(CI)F" "${Admins}:(OI)(CI)F" `
    "${owner}:(OI)(CI)F" "${User}:(OI)(CI)RX" | Out-Null
icacls "$AgentRoot\state" /grant `
    "${User}:(OI)(CI)M" | Out-Null

# 3. Read access to the code and the Python it runs on
foreach ($path in @("$repo\src", "$repo\redteam", $python)) {
    icacls $path /grant "${User}:(OI)(CI)RX" | Out-Null
}

Write-Host ""
Write-Host "Done. Next, as yourself (not elevated):"
Write-Host "  .\deploy\windows\deploy-agent.ps1"
