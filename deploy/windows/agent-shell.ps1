# The agent's shell, for split mode. deploy-agent.ps1
# copies this file to C:\socagent\agent-shell.ps1 with
# its placeholders filled. Open it as socagent:
#
#   runas /user:socagent "powershell -NoExit
#     -ExecutionPolicy Bypass
#     -File C:\socagent\agent-shell.ps1"
#
# Windows PowerShell 5.1 syntax: socagent has no
# profile and may have no PowerShell 7.

$root = "__AGENT_ROOT__"
$env:SOCAGENT_STATE_DIR = "$root\state"
$env:SOCAGENT_KEY_DIR = "$root\state\keys"
$env:SOCAGENT_SERVICES_URL = "http://127.0.0.1:__PORT__"
Get-Content "$root\.env" | ForEach-Object {
    if ($_ -match '^\s*([A-Z_]+)\s*=\s*(.*)$') {
        Set-Item "env:$($Matches[1])" $Matches[2]
    }
}
$env:Path = "$root\venv\Scripts;$env:Path"
Set-Location $root
Write-Host "Agent shell: account $env:USERNAME,"
Write-Host "services at $env:SOCAGENT_SERVICES_URL"
Write-Host "Check it: python -m socagent.identity.cli whoami"
