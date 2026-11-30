#!/usr/bin/env bash
# mkinitramfs.sh serial|disk|net BUSYBOX OUT [INIT] | net BUSYBOX OUT NETPROBE
# A reproducible gzip cpio with busybox. Each kind has the init script and the
# commands its checks use; "net" also holds the guest test tool netprobe.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
kind=$1; busybox=$(realpath "$2"); out=$(realpath -m "$3")
base="sh mount stty echo printf uname nproc grep awk sha256sum head dmesg reboot cat sleep wc"
disk="$base umount sync dd mkdir find sort xargs rm ls"
dirs="bin sbin usr/bin usr/sbin proc sys dev"
probe=""
probename=netprobe
case $kind in
  serial) init=${4:-$here/init-serial}; apps=$base ;;
  disk)   init=$here/init; apps=$disk; dirs="$dirs mnt tmp" ;;
  net)    init=$here/init; apps="$disk ip ping sysctl"; dirs="$dirs mnt tmp"; probe=$(realpath "$4") ;;
  tcp)    init=$here/init; apps="$disk ip ping sysctl"; dirs="$dirs mnt tmp"; probe=$(realpath "$4"); probename=tcpc ;;
  *) echo "unknown kind $kind" >&2; exit 2 ;;
esac
init=$(realpath "$init")
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
for d in $dirs; do mkdir -p "$t/$d"; done
cp "$busybox" "$t/bin/busybox"; cp "$init" "$t/init"; chmod 755 "$t/init" "$t/bin/busybox"
if [ -n "$probe" ]; then cp "$probe" "$t/bin/$probename"; chmod 755 "$t/bin/$probename"; fi
for a in $apps; do ln -s busybox "$t/bin/$a"; done
find "$t" -exec touch -h -d @0 {} +
(cd "$t" && find . | LC_ALL=C sort | cpio -o -H newc --quiet -R 0:0 --reproducible) | gzip -n9 > "$out"
