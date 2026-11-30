#!/usr/bin/env bash
# fetch.sh DIR: download the pinned guest kernel, its modules and a static
# busybox with the package manager, check their SHA-256, and unpack them into
# DIR/x. Nothing is installed. Needs Ubuntu 24.04 package lists.
set -euo pipefail
mkdir -p "$1/pkg" "$1/x"; d=$(realpath "$1")
cd "$d/pkg"
apt-get download -q linux-image-6.8.0-151-generic=6.8.0-151.151 linux-modules-6.8.0-151-generic=6.8.0-151.151 busybox-static=1:1.36.1-6ubuntu3.1
sha256sum -c - <<'SUMS'
0100b9df02a44fd4038bf4f0b98e3f8699bfb6c398d8eeac3c607af34f96a2f8  linux-image-6.8.0-151-generic_6.8.0-151.151_amd64.deb
b1784b7a049c8b1841bcb464bb2b8d101a0c265bf2263059d815bef1f4aed91a  linux-modules-6.8.0-151-generic_6.8.0-151.151_amd64.deb
944b2728f53ceb3916cec2c962873c9951e612408099601751db2a0a5d81e0ed  busybox-static_1%3a1.36.1-6ubuntu3.1_amd64.deb
SUMS
for p in *.deb; do dpkg-deb -x "$p" "$d/x"; done
echo "fc6f2a37b8dafff46ac1ff66361503b1f6eeab0e2df680447299235b7d6453be  $d/x/boot/vmlinuz-6.8.0-151-generic" | sha256sum -c -
