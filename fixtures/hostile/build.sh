#!/bin/sh
# Builds the fixture with Docker (Linux, WSL).
# Output: out/hostile.exe, out/packages.txt, out/hostile.sha256
set -eu
cd "$(dirname "$0")"
docker build --output type=local,dest=out .
cat out/hostile.sha256 out/packages.txt
