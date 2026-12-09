#!/bin/sh
# Builds the fixture with Docker (Linux, WSL).
# Output: out/seh.exe, out/packages.txt, out/seh.sha256
set -eu
cd "$(dirname "$0")"
docker build --output type=local,dest=out .
cat out/seh.sha256 out/packages.txt
