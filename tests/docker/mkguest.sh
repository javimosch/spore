#!/usr/bin/env bash
# mkguest.sh WORK FETCHED: builds, from copies of files already installed on
# this machine (Docker and its tools) and of the files fetch.sh got, WORK/vmlinuz,
# WORK/disk.img (the guest's root), WORK/initramfs.gz and WORK/manifest.txt
# (versions and hashes). Nothing outside WORK is changed.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1/tools"; w=$(realpath "$1"); f=$(realpath "$2"); r=$w/root; img=$w/imgroot
bb=$f/x/usr/bin/busybox
mods=$f/x/lib/modules/6.8.0-151-generic/kernel
cp "$f/x/boot/vmlinuz-6.8.0-151-generic" "$w/vmlinuz"
rm -rf "$r" "$img" "$w/ramfs"
mkdir -p "$r"/{bin,sbin,usr/bin,usr/sbin,lib/modules,lib/x86_64-linux-gnu,lib64,etc,proc,sys,dev,run,tmp,var/lib/docker,var/log,image}
cp "$bb" "$r/bin/busybox"
for a in $("$bb" --list); do [ "$a" = busybox ] || ln -sf /bin/busybox "$r/bin/$a"; done
progs=""
for p in dockerd docker containerd containerd-shim-runc-v2 runc docker-init kmod apparmor_parser; do
  src=$(readlink -f "$(command -v $p)"); cp "$src" "$r/usr/bin/$p"; progs="$progs $src"
done
ln -s /usr/bin/kmod "$r/usr/sbin/insmod"
# Docker looks for the parser at exactly this path, as on Ubuntu
ln -sf /usr/bin/apparmor_parser "$r/sbin/apparmor_parser"
libs=$(for f in $progs; do ldd "$f" 2>/dev/null | awk '/=>/{print $3} /^\t\/.*ld-linux/{print $1}'; done | sort -u)
for l in $libs; do mkdir -p "$r$(dirname "$l")"; cp -L "$l" "$r$l"; done
cp "$mods/fs/overlayfs/overlay.ko.zst" "$r/lib/modules/"
# without its parser Docker runs containers with no AppArmor profile, silently.
# Only the include directories are copied, not this machine's own program profiles.
mkdir -p "$r/etc/apparmor.d" "$r/etc/apparmor" "$r/var/cache/apparmor"
cp -r /etc/apparmor.d/abi /etc/apparmor.d/abstractions /etc/apparmor.d/tunables "$r/etc/apparmor.d/"
if [ -f /etc/apparmor/parser.conf ]; then cp /etc/apparmor/parser.conf "$r/etc/apparmor/"; fi
cp "$here/ginit" "$r/sbin/ginit"; chmod 755 "$r/sbin/ginit"
# as on a real system, /var/run IS the tmpfs /run: a pid file must not survive a
# crash, or Docker refuses to start on the next boot
ln -s /run "$r/var/run"
echo 'root:x:0:0:root:/root:/bin/sh' > "$r/etc/passwd"
printf 'root:x:0:\ndocker:x:999:\n' > "$r/etc/group"
echo '127.0.0.1 localhost guesthost' > "$r/etc/hosts"
: > "$r/etc/resolv.conf"
printf 'ID=spore-guest\nNAME="spore guest"\n' > "$r/etc/os-release"
echo 'only the guest has this' > "$r/guest-marker"
# the one container image: busybox and nothing else
mkdir -p "$img"/{bin,etc,tmp,proc,sys,dev}
cp "$bb" "$img/bin/busybox"
for a in $("$bb" --list); do [ "$a" = busybox ] || ln -s busybox "$img/bin/$a"; done
echo 'root:x:0:0:root:/:/bin/sh' > "$img/etc/passwd"
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime=@0 -C "$img" -cf "$r/image/rootfs.tar" .
truncate -s 0 "$w/disk.img"; truncate -s 1G "$w/disk.img"
mkfs.ext4 -q -F -E lazy_itable_init=0,lazy_journal_init=0 -d "$r" "$w/disk.img"
mkdir -p "$w/ramfs"/{bin,proc,dev,newroot}
cp "$bb" "$w/ramfs/bin/busybox"
for a in sh mount umount sleep switch_root reboot echo; do ln -s busybox "$w/ramfs/bin/$a"; done
cp "$here/initramfs-init" "$w/ramfs/init"; chmod 755 "$w/ramfs/init"
find "$w/ramfs" -exec touch -h -d @0 {} +
(cd "$w/ramfs" && find . | LC_ALL=C sort | cpio -o -H newc --quiet -R 0:0 --reproducible) | gzip -n9 > "$w/initramfs.gz"
{
  dpkg-query -W -f='${Package} ${Version}\n' docker.io containerd runc kmod apparmor
  (cd "$r" && sha256sum usr/bin/dockerd usr/bin/docker usr/bin/containerd usr/bin/containerd-shim-runc-v2 usr/bin/runc usr/bin/docker-init usr/bin/kmod usr/bin/apparmor_parser bin/busybox lib/modules/overlay.ko.zst image/rootfs.tar)
  echo "libraries: $(echo $libs | wc -w)"
  sha256sum "$w/initramfs.gz" "$w/disk.img" | sed "s#$w/##"
} > "$w/manifest.txt"
rm -rf "$img" "$w/ramfs"
du -sh "$r" | sed "s#$w/##"; rm -rf "$r"
