# Build recipe for seh.exe (Phase 4, P4-T9): a Windows x64 console program
# that uses structured exception handling (__try/__except/__finally),
# which GCC does not support, and C++ exceptions. Clang compiles it for
# the MinGW-w64 target against the MinGW-w64 headers, C runtime and GCC
# runtime libraries the Wine build pins (wine/build/packages.lock).
# Pinned: the base image by digest (SR-29) and each package by version;
# every installed package with its exact version is written to
# packages.txt next to the program.
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS build
RUN apk add --no-cache \
        clang22=22.1.3-r2 \
        lld22=22.1.3-r0 \
        mingw-w64-gcc=15.2.0-r0 \
        mingw-w64-binutils=2.45.1-r0 \
        mingw-w64-crt=14.0.0-r0 \
        mingw-w64-headers=14.0.0-r0 \
        mingw-w64-winpthreads=14.0.0-r0
WORKDIR /src
COPY seh.cpp .
# --target and --sysroot: the MinGW-w64 target and its headers and
# libraries; -isystem: libstdc++'s headers, which Clang does not find on
# its own (the directories x86_64-w64-mingw32-g++ -v lists for C++);
# -fms-extensions: __try/__except/__finally; -static: libstdc++
# and libgcc linked in (from mingw-w64-gcc, found through -L), so the
# program needs no DLL beyond Windows' own; -lpthread: winpthreads, which
# MinGW-w64's libstdc++ is built on; --no-insert-timestamp: no build
# time in the PE header; -ffile-prefix-map and -s keep the build directory
# and symbols out (SR-30).
RUN gcc_dir="$(dirname "$(x86_64-w64-mingw32-gcc -print-libgcc-file-name)")" \
 && cxx=/usr/x86_64-w64-mingw32/include/c++/15.2.0 \
 && clang++ --target=x86_64-w64-mingw32 --sysroot=/usr/x86_64-w64-mingw32 \
        -isystem "$cxx" -isystem "$cxx/x86_64-w64-mingw32" -isystem "$cxx/backward" \
        -fuse-ld=lld -fms-extensions -std=c++17 -O2 -Wall -Wextra -Werror \
        -ffile-prefix-map=/src=. -static -s -L"$gcc_dir" \
        -Wl,--no-insert-timestamp \
        -o seh.exe seh.cpp -lpthread \
 && apk list --installed | sort > packages.txt \
 && sha256sum seh.exe > seh.sha256

FROM scratch
COPY --from=build /src/seh.exe /src/packages.txt /src/seh.sha256 /
