$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath (Split-Path -Parent $PSScriptRoot)
wsl.exe -d SCP-G03-Lab -u root -- bash tools/start_engine.sh
if ($LASTEXITCODE) { throw 'WSL engine unavailable' }
wsl.exe -d SCP-G03-Lab -u root -- bash tools/demo.sh
if ($LASTEXITCODE) { throw 'Demo failed. Check the lab logs.' }
