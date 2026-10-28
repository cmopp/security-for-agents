# Split mode, your side: set this shell's environment
# for one role. Dot-source it, so the variables stay
# in the shell:
#
#   . .\deploy\windows\env.ps1 services
#       then: python -m socagent.identity.server
#   . .\deploy\windows\env.ps1 human
#       then, as operator or approver:
#       python -m socagent.identity.cli open-run ...
#       python -m socagent.approval.cli ...
#       python -m socagent.audit.whodunnit ...
#   . .\deploy\windows\env.ps1 local
#       back to local mode in this shell
#
# Both roles share the services' state (state\split\)
# and the audit dir (C:\socagent\state), where the
# agent's decision log and spans are and where the
# approver's decisions are logged. The human role also
# talks to the services over HTTP, as the agent does.
#
# -RedTeam gives the services a fresh state dir under
# state\redteam\, with the keys kept in state\split\,
# so that redteam/05 never writes into the split
# state you use for runs.

param(
    [ValidateSet("services", "human", "local")]
    [string]$Role = "human",
    [string]$AgentRoot = "C:\socagent",
    [int]$Port = 8765,
    [switch]$RedTeam
)

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$venvScripts = "$repo\.venv\Scripts"
if (-not ($env:Path -split ';' -contains $venvScripts)) {
    $env:Path = "$venvScripts;$env:Path"
}
foreach ($name in @(
    "SOCAGENT_STATE_DIR", "SOCAGENT_AUDIT_DIR",
    "SOCAGENT_KEY_DIR", "SOCAGENT_SERVICES_URL"
)) {
    Remove-Item "Env:$name" -ErrorAction Ignore
}
if ($Role -eq "local") {
    Write-Host "Local mode: everything in this process."
    return
}

$split = "$repo\state\split"
$env:SOCAGENT_STATE_DIR = $split
$env:SOCAGENT_AUDIT_DIR = "$AgentRoot\state"
if ($RedTeam -and $Role -eq "services") {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $env:SOCAGENT_STATE_DIR = `
        "$repo\state\redteam\$stamp-05-split"
    $env:SOCAGENT_KEY_DIR = "$split\keys"
    Write-Host "Red-team services state:"
    Write-Host "  $env:SOCAGENT_STATE_DIR"
}
if ($Role -eq "human") {
    $env:SOCAGENT_SERVICES_URL = "http://127.0.0.1:$Port"
}
Write-Host "Split mode, $Role role."
