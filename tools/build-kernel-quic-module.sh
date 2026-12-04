#!/bin/sh
# Builds lxin/quic's module without autotools: the CHECK_KSYMS probes from
# its configure.ac, in shell.
#
#   build-kernel-quic-module.sh <lxin/quic checkout>
set -e
[ -d "$1/modules" ] || { echo "usage: $0 <lxin/quic checkout>" >&2; exit 2; }
cd "$1/modules"
K=/lib/modules/$(uname -r)/build

# CHECK_KSYMS([pattern], [file], [flag if found], [flag if missing])
kc=$(sed -n 's/^[[:space:]]*CHECK_KSYMS(\[\(.*\)\], \[\(.*\)\], \[\(.*\)\], \[\(.*\)\])$/\1|\2|\3|\4/p' ../configure.ac |
    while IFS='|' read -r pat file found missing; do
        if grep -q "$pat" "$K/$file" 2>/dev/null; then flag=$found; else flag=$missing; fi
        [ -z "$flag" ] || printf ' -DLINUX_KERNEL_NO_%s=' "$flag"
    done)

make -j"$(nproc)" -C "$K" M="$PWD/net/quic" modules ROOTDIR="$PWD" CONFIG_IP_QUIC=m KCFLAGS="$kc"
ls -l net/quic/quic.ko
