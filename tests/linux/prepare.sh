#!/usr/bin/env bash
# prepare.sh WORK FETCHED: from what fetch.sh got, make WORK/serial, WORK/disk and
# WORK/net, each with vmlinuz, initramfs.gz, busybox under x/ and tools/ for logs.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1"; w=$(realpath "$1"); f=$(realpath "$2")
bb=$f/x/usr/bin/busybox
for k in serial disk net; do
  mkdir -p "$w/$k/tools" "$w/$k/x/usr/bin"
  cp "$f/x/boot/vmlinuz-6.8.0-151-generic" "$w/$k/vmlinuz"
  cp "$bb" "$w/$k/x/usr/bin/busybox"
done
gcc -O2 -static -o "$w/net/netprobe" "$here/netprobe.c"
"$here/mkinitramfs.sh" serial "$bb" "$w/serial/initramfs.gz"
"$here/mkinitramfs.sh" disk "$bb" "$w/disk/initramfs.gz"
"$here/mkinitramfs.sh" net "$bb" "$w/net/initramfs.gz" "$w/net/netprobe"
(cd "$w" && sha256sum */vmlinuz */initramfs.gz net/netprobe) | tee "$w/manifest.txt"
