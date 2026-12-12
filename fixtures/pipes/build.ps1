# Builds the fixture with Docker Desktop on Windows (PowerShell).
# Output: out\pipes.exe, out\packages.txt, out\pipes.sha256
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
docker build --output type=local,dest=out .
Get-Content out\pipes.sha256
Get-Content out\packages.txt
