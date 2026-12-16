#!/bin/sh
# Builds the fixture with Docker (Linux, WSL).
# Output: out/pipes.exe, out/packages.txt, out/pipes.sha256
set -eu
cd "$(dirname "$0")"
docker build --output type=local,dest=out .
cat out/pipes.sha256 out/packages.txt
