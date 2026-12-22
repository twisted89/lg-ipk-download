#!/usr/bin/env bash
# Cross-compile the TV-native RO-exchange CLI binary (32-bit ARM,
# soft-float, dynamically linked against the TV's own glibc 2.24):
#
#   dist/ncg-cli  standalone CLI: drives the TV's libncg_agent.so
#                 for tv/ro-exchange.js (Node 0.12 compatible)
#
# Why not static, and why not the host glibc: a -static armhf binary
# fails every dlopen() on the TV ("cannot open shared object file"),
# even for /lib/libc.so.6, and -static-pie needs rcrt1.o which the
# cross debs do not ship. The TV userland is 32-bit ARM soft-float
# (no Tag_ABI_VFP_args in its libc or libncg_agent.so.1.0.0) despite
# the aarch64 kernel, so build with arm-linux-gnueabi-gcc
# -mfloat-abi=soft and link against pulled TV glibc 2.24 via a fake
# --sysroot (armel headers/crt, TV libc/ld/libdl/libgcc_s, plus a
# rewritten libc.so script and the host libc_nonshared.a, whose
# __aeabi_* aliases TV 2.24 does not export dynamically).
#
# Prerequisites (see ~/x-tools, ~/tv-libc):
#   * armel cross toolchain: apt install gcc-arm-linux-gnueabi, or
#     apt-get download + dpkg-deb -x into ~/x-tools/armel-root
#     (no sudo needed).
#   * TV glibc 2.24 pulled into ~/tv-libc (libc.so.6, ld-linux.so.3,
#     libdl.so.2, libgcc_s.so.1) -- see ~/pull-tv-libc.sh.
#
# Usage:
#   ncg/build.sh
set -euo pipefail
cd "$(dirname "$0")"

if command -v arm-linux-gnueabi-gcc >/dev/null 2>&1; then
  CC=arm-linux-gnueabi-gcc
  PREFIX="$(dirname "$(command -v arm-linux-gnueabi-gcc)")/.."
elif [ -x "$HOME/x-tools/armel-root/usr/bin/arm-linux-gnueabi-gcc" ]; then
  # No-sudo toolchain: apt-get download + dpkg-deb -x into ~/x-tools
  CC="$HOME/x-tools/armel-root/usr/bin/arm-linux-gnueabi-gcc"
  PREFIX="$HOME/x-tools/armel-root/usr"
  # The extracted binutils (as/ld) link against libbfd/libopcodes from
  # the same tree, which the loader cannot find without this.
  export LD_LIBRARY_PATH="$PREFIX/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
else
  echo "error: arm-linux-gnueabi-gcc not found" >&2
  echo "  install it:  apt install gcc-arm-linux-gnueabihf" >&2
  echo "  (armel, soft-float -- the gnueabihf headers lack gnu/stubs-soft.h)" >&2
  echo "  or extract the debs into ~/x-tools/armel-root (no sudo needed)" >&2
  exit 1
fi

ARMEL_LIB="$PREFIX/arm-linux-gnueabi/lib"
TVLIB="$HOME/tv-libc"
SYSROOT="$HOME/tv-sysroot"
S_LIB="$SYSROOT/usr/arm-linux-gnueabi/lib"

for f in "$ARMEL_LIB/libc_nonshared.a" "$ARMEL_LIB/crt1.o" \
         "$TVLIB/libc.so.6" "$TVLIB/ld-linux.so.3" \
         "$TVLIB/libdl.so.2" "$TVLIB/libgcc_s.so.1"; do
  if [ ! -e "$f" ]; then
    echo "error: missing prerequisite $f" >&2
    if [[ "$f" == "$TVLIB/"* ]]; then
      echo "  pull the TV glibc 2.24 files into ~/tv-libc first (see header)" >&2
    fi
    exit 1
  fi
done

echo "== build tv-sysroot =="
mkdir -p "$S_LIB" dist
ln -sfn "$PREFIX/arm-linux-gnueabi/include" "$SYSROOT/usr/arm-linux-gnueabi/include"
cp -a "$ARMEL_LIB"/crt1.o "$ARMEL_LIB"/crti.o "$ARMEL_LIB"/crtn.o \
      "$ARMEL_LIB"/Scrt1.o "$ARMEL_LIB"/Mcrt1.o "$ARMEL_LIB"/gcrt1.o "$S_LIB/"
cp -a "$ARMEL_LIB/libc_nonshared.a" "$S_LIB/"
ln -sf "$TVLIB/libc.so.6"     "$S_LIB/libc.so.6"
ln -sf "$TVLIB/ld-linux.so.3" "$S_LIB/ld-linux.so.3"
ln -sf "$TVLIB/libdl.so.2"    "$S_LIB/libdl.so"
ln -sf "$TVLIB/libgcc_s.so.1" "$S_LIB/libgcc_s.so.1"
# collect2 forwards --sysroot to ld, so the script must use
# /usr/arm-linux-gnueabi/... paths (ld prefixes them with the sysroot).
# -B"$S_LIB" makes this script win over the toolchain's own libc.so.
# Do NOT add -Wl,--sysroot: ld then looks inside the sysroot for
# absolute paths and fails.
cat > "$S_LIB/libc.so" <<'EOF'
OUTPUT_FORMAT(elf32-littlearm)
GROUP ( /usr/arm-linux-gnueabi/lib/libc.so.6 /usr/arm-linux-gnueabi/lib/libc_nonshared.a AS_NEEDED ( /usr/arm-linux-gnueabi/lib/ld-linux.so.3 ) )
EOF

echo "== compile + link dynamically against TV glibc 2.24 =="
"$CC" --sysroot="$SYSROOT" -B"$S_LIB" -mfloat-abi=soft -O2 -Wall -Wextra \
  -o dist/ncg-cli ncg-cli.c -ldl -Wl,--dynamic-linker,/lib/ld-linux.so.3
chmod 755 dist/ncg-cli

RE="$(dirname "$CC")/arm-linux-gnueabi-readelf"
file dist/ncg-cli 2>/dev/null || true
"$RE" -l dist/ncg-cli | grep -A1 -i interp || true
"$RE" -d dist/ncg-cli | grep -E 'NEEDED|SONAME|FLAGS|RPATH|RUNPATH' || true
echo "== version requirements (must be GLIBC_2.4 only) =="
"$RE" -V dist/ncg-cli || true
echo "== float ABI (must NOT show Tag_ABI_VFP_args) =="
"$RE" -A dist/ncg-cli | grep -iE 'vfp|float|pcs' || true

echo "built into dist/"
