# Builds the fixture with Docker Desktop on Windows (PowerShell).
# Output: out\hello-crt.exe, out\packages.txt, out\hello-crt.sha256
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
docker build --output type=local,dest=out .
Get-Content out\hello-crt.sha256
Get-Content out\packages.txt
