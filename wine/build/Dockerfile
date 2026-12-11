# Minimal console-only Wine on musl (P4-T1, done early for P3-T1), and the
# system-call trace Phase 3 is planned from. Run by
# .github/workflows/wine-image.yml:
#     docker build --output type=local,dest=out wine/build
#
# Pinned and verified (SR-29): the base image by digest; the Wine source
# by SHA-256 (its upstream signature was checked when the pin was made,
# see README.md); every Alpine package the build adds by SHA-256, in
# packages.lock. To renew the package pins (Alpine replaces a package when
# it publishes a fix, and the old file leaves the mirror, so the build then
# fails until the pins are renewed on purpose):
#     docker build --target pins --output type=local,dest=. wine/build

# build-base: gcc, make, musl-dev. mingw-w64-gcc: the PE cross-compiler
# that --enable-archs requires for Wine's Windows-side DLLs. flex and
# bison: Wine's parsers. linux-headers: kernel UAPI headers. perl: build
# scripts. xz: compressing the output. strace: the trace.
ARG PACKAGES="build-base mingw-w64-gcc flex bison linux-headers perl xz strace"

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf AS base

# Writes packages.lock: the SHA-256 and file name of every package
# `apk add $PACKAGES` installs on top of the base image, dependencies
# included. File names carry the exact version.
FROM base AS lock
ARG PACKAGES
WORKDIR /pins
RUN apk info -v | sort > /before \
 && apk add --no-cache ${PACKAGES} \
 && apk info -v | sort > /after \
 && comm -13 /before /after | sed 's/-[^-]*-r[0-9]*$//' > names \
 && apk fetch --no-cache $(cat names) \
 && sha256sum *.apk > packages.lock \
 && test "$(wc -l < packages.lock)" = "$(wc -l < names)"
FROM scratch AS pins
COPY --from=lock /pins/packages.lock /

# Everything the build needs from the network is fetched and verified in
# this stage, and only here (P4-S1, SR-29; ADR 0061):
# - the pinned packages: apk fetches each by name, then sha256sum -c
#   requires every pinned file name (so every version) and hash, and no
#   other file may be present;
# - the Wine source, checked against its pinned SHA-256 (its upstream
#   signature was checked when the pin was made, wine/build/README.md).
FROM base AS sources
WORKDIR /pkgs
COPY packages.lock .
RUN apk fetch --no-cache $(sed -e 's/^[0-9a-f]*  //' -e 's/-[^-]*-r[0-9]*\.apk$//' packages.lock) \
 && sha256sum -c packages.lock \
 && test "$(ls *.apk | wc -l)" = "$(wc -l < packages.lock)"
ARG WINE_VERSION=11.0
ARG WINE_SHA256=c07a6857933c1fc60dff5448d79f39c92481c1e9db5aa628db9d0358446e0701
WORKDIR /src
RUN wget -q "https://dl.winehq.org/wine/source/11.0/wine-${WINE_VERSION}.tar.xz" \
 && echo "${WINE_SHA256}  wine-${WINE_VERSION}.tar.xz" | sha256sum -c -

# From here on every step runs with no network (RUN --network=none: only
# the loopback interface; Dockerfile reference, RUN --network, minimum
# Dockerfile version 1.3, in the frontend BuildKit bundles). Each such
# step starts with require-offline, which fails the build unless the
# loopback is the only network interface, so a step that lost its
# --network=none cannot pass unnoticed.
FROM base AS build
COPY require-offline /usr/local/bin/require-offline
COPY --from=sources /pkgs /pkgs
COPY --from=sources /src /src
# The pinned files are checked again after the copy, and apk installs from
# them alone (--no-network: every dependency must be among them). apk also
# checks each package's Alpine signature, as for any install.
RUN --network=none require-offline \
 && cd /pkgs \
 && sha256sum -c packages.lock \
 && apk add --no-cache --no-network ./*.apk \
 && cd / && rm -rf /pkgs

ARG WINE_VERSION=11.0
ARG WINE_SHA256=c07a6857933c1fc60dff5448d79f39c92481c1e9db5aa628db9d0358446e0701
WORKDIR /src
RUN --network=none require-offline \
 && echo "${WINE_SHA256}  wine-${WINE_VERSION}.tar.xz" | sha256sum -c - \
 && tar -xJf "wine-${WINE_VERSION}.tar.xz"

# Console only, 64-bit only (spec P4-T1). Every option below is listed by
# Wine 11.0's `./configure --help`.
#
# The rpath: Wine's Unix libraries (ws2_32.so and the rest) name ntdll.so
# as a DT_NEEDED dependency, and Wine loads ntdll.so itself by full path.
# glibc reuses it; musl does not. musl 1.2.6 ldso/dynlink.c matches a bare
# name against loaded libraries only by "shortname" (lines 1110-1113),
# which a library loaded by explicit path does not get (lines 1225-1226),
# so the search fails and Wine stops with "could not load kernel32.dll,
# status c0000135" (seen in the first build). With an rpath of $ORIGIN the
# search finds ntdll.so beside the library, and musl sees it is the same
# file (device and inode) already loaded and reuses it (lines 1170-1176);
# musl expands $ORIGIN for libraries (lines 910-921). Wine's configure sets
# no rpath on Linux (configure line 11105; macOS gets @loader_path, line
# 11863). makedep writes UNIXLDFLAGS into each link rule when the Makefile
# is generated, but every Unix link rule ends with $(LDFLAGS), which make
# expands when it runs and configure leaves empty; so the rpath goes there
# ($$ is make's literal $, the quotes keep the shell from expanding it).
# The loader and wineserver get it too, which changes nothing for them.
WORKDIR /src/wine-${WINE_VERSION}
RUN --network=none require-offline \
 && ./configure --prefix=/opt/wine \
      --enable-archs=x86_64 --disable-tests --disable-win16 \
      --without-x --without-wayland \
      --without-alsa --without-capi --without-coreaudio --without-cups \
      --without-dbus --without-ffmpeg --without-fontconfig --without-freetype \
      --without-gettext --without-gphoto --without-gnutls --without-gssapi \
      --without-gstreamer --without-krb5 --without-netapi --without-opencl \
      --without-opengl --without-oss --without-pcap --without-pcsclite \
      --without-pulse --without-sane --without-sdl --without-udev \
      --without-usb --without-v4l2 --without-vulkan \
 && sed -i "s|^LDFLAGS = \$|LDFLAGS = -Wl,-rpath,'\$\$ORIGIN'|" Makefile \
 && grep -x "LDFLAGS = -Wl,-rpath,'\$\$ORIGIN'" Makefile \
 && make -j"$(nproc)" \
 && make install-lib \
 && readelf -d /opt/wine/lib/wine/x86_64-unix/ws2_32.so | grep -F 'RUNPATH' | grep -F '$ORIGIN'

# Trim (spec section 5, memory budget: "trim Wine (unused DLLs, tests,
# debug symbols) before raising it"). Keel's root filesystem is in RAM.
# - `make install-lib`, not `make install`: no headers, import libraries
#   or build tools (widl, winebuild, winegcc, ...). Wine 11.0
#   tools/makedep.c line 124 lists install-lib, install-dev,
#   install-unixlib and install-test as separate targets.
# - Debug information stripped: 909 MB installed (wine-image run
#   46283401328) becomes about 279 MB (`du` below: 272,028 KiB in run
#   46794916650, 2026-12-02). makedep's own
#   strip (`install --strip-program`, lines 2461-2470 and 4794-4804) does
#   not work here: Alpine's `install` is BusyBox's, which has no
#   --strip-program and strips with the host `strip` only (BusyBox
#   coreutils/install.c). So strip after installing: the ELF files with
#   binutils' strip, the PE files with the PE cross-compiler's
#   (configure.ac line 460 makes it Wine's x86_64 STRIP). --strip-debug
#   keeps the symbol tables and the "Wine builtin DLL" mark at offset
#   0x40 of each PE file, which Wine uses to tell its own DLLs from
#   native ones (checked on the stripped tree; checked again below).
RUN --network=none require-offline \
 && strip --strip-debug /opt/wine/bin/wine /opt/wine/bin/wineserver \
      /opt/wine/lib/wine/x86_64-unix/* \
 && x86_64-w64-mingw32-strip --strip-debug /opt/wine/lib/wine/x86_64-windows/* \
 && head -c 80 /opt/wine/lib/wine/x86_64-windows/ntdll.dll | tail -c 16 | grep -F 'Wine builtin DLL' \
 && du -s /opt/wine

# The trace (spec section 10, "trace first"): on the CI runner's real
# Linux kernel, through musl. The prefix is created first and traced on
# its own, then the command Phase 3 must run is traced warm, in full and
# as counts. -s 256 keeps arguments such as command lines readable (paths
# are printed in full regardless). "Warm" still includes wineboot: the
# first process of every session runs `wineboot --init` (Wine 11.0
# dlls/ntdll/unix/env.c, build_initial_params), which redoes the wine.inf
# install only when .update-timestamp is stale (programs/wineboot/
# wineboot.c, update_wineprefix).
#
# The prefix template (P4-T3: pre-generated on Linux and packed into the
# initramfs, so Keel need not survive first-run prefix creation yet) is
# the prefix as `wineboot --init` left it, before the warm runs: `wineserver
# -w` (Wine 11.0 server/main.c line 100) waits for the server to exit,
# and on its way out it writes the registry files (server/request.c,
# close_socket_timeout calls flush_registry). It shuts down 3 s after its
# last user process ends (server/process.c, process_died and
# server_shutdown_timeout; master_socket_timeout, server/main.c line 47).
FROM build AS trace
ENV WINEPREFIX=/tmp/prefix WINEDEBUG=-all PATH=/opt/wine/bin:$PATH
WORKDIR /trace
RUN --network=none require-offline || exit 1; \
    strace -f -s 256 -o prefix-trace.txt wineboot --init > prefix-stdout.txt 2>&1; \
    echo "exit $?" >> prefix-stdout.txt; \
    wineserver -w; \
    cd /tmp && tar -cf - prefix | xz -9 > /trace/wine-prefix-11.0-musl-x86_64.tar.xz; cd /trace; \
    strace -f -s 256 -o trace.txt wine cmd /c echo hello > hello-stdout.txt 2>&1; \
    echo "exit $?" >> hello-stdout.txt; \
    strace -f -c -o counts.txt wine cmd /c echo hello > /dev/null 2>&1; \
    apk list --installed | sort > packages.txt; \
    uname -srm > kernel.txt; \
    cd /opt && tar -cf - wine | xz -9 > /trace/wine-11.0-musl-x86_64.tar.xz; \
    cd /trace && sha256sum * > SHA256SUMS

FROM scratch
COPY --from=trace /trace/ /
