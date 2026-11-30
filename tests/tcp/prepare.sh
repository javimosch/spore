#!/usr/bin/env bash
# prepare.sh WORK: after tests/linux/prepare.sh, make WORK/tcp from WORK/net: the
# same kernel and busybox, an initramfs with the TCP client, and a host copy of it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); w=$(realpath "$1")
mkdir -p "$w/tcp/tools" "$w/tcp/x/usr/bin"
cp "$w/net/vmlinuz" "$w/tcp/vmlinuz"; cp "$w/net/x/usr/bin/busybox" "$w/tcp/x/usr/bin/busybox"
gcc -O2 -Wall -static -o "$w/tcp/tcpc" "$here/tcpc.c"
"$here/../linux/mkinitramfs.sh" tcp "$w/tcp/x/usr/bin/busybox" "$w/tcp/initramfs.gz" "$w/tcp/tcpc"
sha256sum "$w/tcp/initramfs.gz" "$w/tcp/tcpc"
