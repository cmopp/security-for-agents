# Module 5, split mode: install the agent for its
# account, and set up the keys. Run as yourself, not
# elevated, after setup-agent-account.ps1. Run again
# after requirements-lock.txt changes; code changes
# need nothing (the install is editable, and socagent
# reads src\ in place).
#
#   .\deploy\windows\deploy-agent.ps1
#
# 1. A venv at C:\socagent\venv, built from the same
#    Python as .venv, with the locked dependencies and
#    an editable install of this repo. You own it and
#    socagent can only read it: the agent cannot change
#    its own code.
# 2. C:\socagent\.env with GOOGLE_API_KEY and
#    GEMINI_MODEL, copied from the repo's .env. The
#    agent holds the model's key; it holds no key that
#    authorises anything.
# 3. The services' keys in state\split\keys: the
#    broker's and one per human. Split mode keeps its
#    own state under state\split\, apart from local
#    mode's state\.
# 4. The agent's key pair in C:\socagent\state\keys,
#    and its public half registered with the services.
# 5. C:\socagent\agent-shell.ps1, which the agent's
#    shell runs.

param(
    [string]$AgentRoot = "C:\socagent",
    [int]$Port = 8765
)
$ErrorActionPreference = "Stop"

$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$cfg = Get-Content "$repo\.venv\pyvenv.cfg" |
    Where-Object { $_ -match '^\s*home\s*=' }
$python = Join-Path ($cfg -split '=', 2)[1].Trim() `
    "python.exe"
$venv = "$AgentRoot\venv"
$agentPy = "$venv\Scripts\python.exe"
$repoPy = "$repo\.venv\Scripts\python.exe"
$split = "$repo\state\split"

if (-not (Test-Path "$AgentRoot\state")) {
    throw "Run setup-agent-account.ps1 first."
}

# 1. The venv
if (-not (Test-Path $agentPy)) {
    & $python -m venv $venv
}
& $agentPy -m pip install --disable-pip-version-check `
    -q -r "$repo\requirements-lock.txt"
& $agentPy -m pip install --disable-pip-version-check `
    -q --no-deps -e $repo
Write-Host "Agent venv: $venv"

# 2. The model's key, for the agent
$agentEnv = "$AgentRoot\.env"
if (-not (Test-Path $agentEnv)) {
    Get-Content "$repo\.env" |
        Where-Object {
            $_ -match '^\s*(GOOGLE_API_KEY|GEMINI_MODEL)\s*='
        } |
        Set-Content $agentEnv
    Write-Host "Wrote $agentEnv (model settings only)."
}

# 3. The services' keys
$env:SOCAGENT_STATE_DIR = $split
Remove-Item Env:SOCAGENT_KEY_DIR -ErrorAction Ignore
Remove-Item Env:SOCAGENT_SERVICES_URL -ErrorAction Ignore
& $repoPy -m socagent.identity.cli init --without-agent

# 4. The agent's key
$agentKeys = "$AgentRoot\state\keys"
if (-not (Test-Path "$agentKeys\agent-socagent.pem")) {
    $env:SOCAGENT_KEY_DIR = $agentKeys
    & $agentPy -m socagent.identity.cli keygen `
        agent:socagent
    Remove-Item Env:SOCAGENT_KEY_DIR
    & $repoPy -m socagent.identity.cli register `
        agent:socagent --kind agent --replace `
        --public-key "$agentKeys\agent-socagent.pub.pem"
}

# 5. The agent's shell
$shell = Get-Content "$PSScriptRoot\agent-shell.ps1" -Raw
$shell = $shell.Replace("__AGENT_ROOT__", $AgentRoot)
$shell = $shell.Replace("__PORT__", "$Port")
Set-Content "$AgentRoot\agent-shell.ps1" $shell
Remove-Item Env:SOCAGENT_STATE_DIR

Write-Host ""
Write-Host "Done. Start the services in a shell of yours:"
Write-Host "  . .\deploy\windows\env.ps1 services"
Write-Host "  python -m socagent.identity.server"
Write-Host "Open the agent's shell:"
Write-Host ("  runas /user:socagent ""powershell -NoExit " +
    "-ExecutionPolicy Bypass -File " +
    "$AgentRoot\agent-shell.ps1""")
