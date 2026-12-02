#!/usr/bin/env bash
# mkguest.sh WORK [plant-test-ca]: after tests/linux/prepare.sh and
# tests/tcp/prepare.sh, make WORK/https: the TCP guest plus COPIES of this
# machine's installed curl, its libraries and the CA bundle (hashes and package
# versions in manifest.txt), and a test PKI made now. Nothing is installed.
# The guest's system bundle is Ubuntu's alone; the test authority is only in
# /etc/ssl/test-bundle.crt. plant-test-ca is the planted bug: it adds it to both.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); w=$(realpath "$1"); out=$w/https; plant=${2:-}
rm -rf "$out"; mkdir -p "$out/tools" "$out/x/usr/bin" "$out/root"
cp "$w/tcp/vmlinuz" "$out/vmlinuz"; cp "$w/tcp/x/usr/bin/busybox" "$out/x/usr/bin/busybox"
"$here/pki.sh" "$out/pki"
(cd "$out/root" && gzip -dc "$w/tcp/initramfs.gz" | cpio -i -d --quiet)
curl=$(command -v curl)
libs=$(ldd "$curl" | awk '/=>/{print $3} /^\t\/.*ld-linux/{print $1}' | sort -u)
mkdir -p "$out/root/usr/bin" "$out/root/etc/ssl/certs"
cp -L "$curl" "$out/root/usr/bin/curl"
for l in $libs; do mkdir -p "$out/root$(dirname "$l")"; cp -L "$l" "$out/root$l"; done
system=/etc/ssl/certs/ca-certificates.crt
cp -L "$system" "$out/root$system"
cat "$system" "$out/pki/testca.crt" > "$out/root/etc/ssl/test-bundle.crt"
if [ "$plant" = plant-test-ca ]; then cp "$out/root/etc/ssl/test-bundle.crt" "$out/root$system"; fi
cp "$system" "$out/system-bundle.crt"
{
  dpkg-query -W -f='${Package} ${Version}\n' curl ca-certificates libcurl4t64 libssl3t64 libc6
  for f in /usr/bin/curl $libs "$system"; do (cd "$out/root" && sha256sum ".$f"); done
} > "$out/manifest.txt"
find "$out/root" -exec touch -h -d @0 {} +
(cd "$out/root" && find . | LC_ALL=C sort | cpio -o -H newc --quiet -R 0:0 --reproducible) | gzip -n9 > "$out/initramfs.gz"
du -h "$out/initramfs.gz" | cut -f1; wc -l < "$out/manifest.txt"
