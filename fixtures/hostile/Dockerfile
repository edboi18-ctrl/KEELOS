# Build recipe for hostile.exe (Phase 4, P4-S4 and P4-S5): a Windows x64
# console program built with MinGW-w64, the same cross-compiler packages,
# at the same versions, as the Wine build (wine/build/packages.lock).
# Everything is pinned: the base image by digest (SR-29) and each
# compiler package by version; every installed package with its exact
# version is written to packages.txt next to the program, so a rebuild
# can be compared exactly.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
RUN apk add --no-cache \
        mingw-w64-gcc=15.2.0-r0 \
        mingw-w64-binutils=2.45.1-r0 \
        mingw-w64-crt=14.0.0-r0 \
        mingw-w64-headers=14.0.0-r0 \
        mingw-w64-winpthreads=14.0.0-r0
WORKDIR /src
COPY hostile.c .
# -Wl,--no-insert-timestamp: no build time in the PE header (GNU ld, PE
# options); -ffile-prefix-map and -s keep the build directory and
# symbols out (SR-30).
RUN x86_64-w64-mingw32-gcc -std=c11 -O2 -Wall -Wextra -Werror \
        -ffile-prefix-map=/src=. -s -Wl,--no-insert-timestamp \
        -o hostile.exe hostile.c -lpsapi \
 && apk list --installed | sort > packages.txt \
 && sha256sum hostile.exe > hostile.sha256

FROM scratch
COPY --from=build /src/hostile.exe /src/packages.txt /src/hostile.sha256 /
