#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-only
set -euo pipefail
ANDROID_NDK="${ANDROID_NDK:-$HOME/Android/Sdk/ndk/android-ndk-r30}"
CC="${CC:-$ANDROID_NDK/toolchains/llvm/prebuilt/darwin-x86_64/bin/aarch64-linux-android34-clang}"
OUT="$(cd "$(dirname "$0")" && pwd)/build"
mkdir -p "$OUT"
CFLAGS="-O2 -g -Wall -Wextra -Wno-unused-parameter -fPIE -fstack-protector-strong -pie"
"$CC" $CFLAGS -o "$OUT/su_daemon" "$(dirname "$0")/su_daemon.c"
"$CC" $CFLAGS -o "$OUT/su" "$(dirname "$0")/su.c"
"$CC" $CFLAGS -o "$OUT/poc_capmod" "$(dirname "$0")/poc_capmod.c"
ls -l "$OUT/su_daemon" "$OUT/su" "$OUT/poc_capmod"
