# Builds the fixture with Docker Desktop on Windows (PowerShell).
# Output: out\hostile.exe, out\packages.txt, out\hostile.sha256
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
docker build --output type=local,dest=out .
Get-Content out\hostile.sha256
Get-Content out\packages.txt
