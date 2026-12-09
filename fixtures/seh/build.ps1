# Builds the fixture with Docker Desktop on Windows (PowerShell).
# Output: out\seh.exe, out\packages.txt, out\seh.sha256
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
docker build --output type=local,dest=out .
Get-Content out\seh.sha256
Get-Content out\packages.txt
