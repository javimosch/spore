#!/usr/bin/env bash
# props.sh SUPDIR FETCHED on|off: isolation's properties, seen from OUTSIDE the
# process that holds the guest, while a guest runs (CRITERIA rules 3-5,
# approved 2026-12-07; nothing is planted in spore).
#   on   every check must show confinement
#   off  the control: every check must show the opposite, so each check can see
#        what it looks for
# Checks: no_new_privs, seccomp filter mode, no effective capabilities, a secret
# in the caller's environment is gone, an inherited descriptor is gone, a host
# file outside the run is not visible through the process's root, and the host's
# / is not mounted anywhere at the top of it.
set -uo pipefail
B=$(realpath "$1"); F=$(realpath "$2"); mode=$3
case $mode in on|off) ;; *) echo "usage: props.sh SUPDIR FETCHED on|off" >&2; exit 2 ;; esac
t=$(mktemp -d); trap '[ $sp -gt 0 ] && kill -9 $sp 2>/dev/null; rm -rf "$t"' EXIT
sp=0
r=$t/root; mkdir -p $r/bin $r/proc $r/dev
cp $F/x/usr/bin/busybox $r/bin/busybox
for a in sh echo sleep reboot; do ln -s busybox $r/bin/$a; done
printf '#!/bin/sh\necho PROPS-UP\nsleep 6\necho PROPS-END\nreboot -f\n' > $r/init; chmod 755 $r/init
(cd $r && find . | LC_ALL=C sort | cpio -o -H newc --quiet -R 0:0) | gzip -n > $t/initrd.gz
printf 'PROPS-UP\nPROPS-END\n' > $t/expect
mkdir $t/outside; echo canary > $t/outside/canary
K=$F/x/boot/vmlinuz-6.8.0-151-generic
SPORE_PROBE_SECRET=probe-$$ $B/spore $K --initrd $t/initrd.gz --cmdline "console=ttyS0 reboot=k panic=-1 acpi=off pci=off" \
  --report $t/r.json --expect-file $t/expect --isolate $mode --timeout-ms 15000 \
  < /dev/null > $t/out 2>&1 9< $t/outside/canary &
sp=$!
# the process that holds the guest: the deepest one with a single child
for i in $(seq 50); do grep -q PROPS-UP $t/out 2>/dev/null && break; sleep 0.1; done
grep -q PROPS-UP $t/out || { echo "FAIL setup: guest did not start"; cat $t/out | tail -5; exit 1; }
c=$sp
while k=$(cat /proc/$c/task/$c/children 2>/dev/null) && [ -n "$k" ] && [ $(echo $k | wc -w) = 1 ]; do c=${k% }; done
st=/proc/$c/status
nnp=$(awk '/^NoNewPrivs:/{print $2}' $st); sec=$(awk '/^Seccomp:/{print $2}' $st); cap=$(awk '/^CapEff:/{print $2}' $st)
env_has=no; tr '\0' '\n' < /proc/$c/environ 2>/dev/null | grep -q "^SPORE_PROBE_SECRET=" && env_has=yes
fd_has=no; for f in /proc/$c/fd/*; do [ "$(readlink $f)" = "$t/outside/canary" ] && fd_has=yes; done
root_sees=no; [ -r /proc/$c/root$t/outside/canary ] && [ "$(cat /proc/$c/root$t/outside/canary 2>/dev/null)" = canary ] && root_sees=yes
# the host's / anywhere at the top of the process's root (e.g. an old root left
# mounted) makes every host file reachable, whatever its path
host_root=$(stat -c %d:%i /)
for d in /proc/$c/root /proc/$c/root/* /proc/$c/root/.[!.]*; do
  [ -d "$d" ] && [ "$(stat -L -c %d:%i "$d" 2>/dev/null)" = "$host_root" ] && root_sees=yes
done
got="nnp=$nnp seccomp=$sec capeff=$cap env=$env_has fd=$fd_has root=$root_sees"
echo "isolate $mode, pid $c (top $sp): $got"
if [ $mode = on ]; then want="nnp=1 seccomp=2 capeff=0000000000000000 env=no fd=no root=no"
else want=""; fi
wait $sp; code=$?; sp=0
[ $code = 0 ] || { echo "FAIL run: spore exit $code $(head -c 300 $t/r.json)"; exit 1; }
grep -q "\"isolation\":\"$mode\"" $t/r.json || { echo "FAIL report: isolation is not $mode"; exit 1; }
if [ $mode = on ]; then
  [ "$got" = "$want" ] || { echo "FAIL confinement: want $want"; exit 1; }
  echo "PASS isolation on: no_new_privs, seccomp, no capabilities, no secret, no inherited descriptor, no host file"
else
  # the control: each check must see the unconfined value
  bad=""
  [ "$nnp" = 0 ] || bad="$bad nnp"; [ "$sec" = 0 ] || bad="$bad seccomp"
  [ "$cap" != 0000000000000000 ] || bad="$bad capeff"; [ $env_has = yes ] || bad="$bad env"
  [ $fd_has = yes ] || bad="$bad fd"; [ $root_sees = yes ] || bad="$bad root"
  [ -z "$bad" ] || { echo "FAIL control: these checks cannot see an unconfined process:$bad"; exit 1; }
  echo "PASS control (isolation off): every check sees the unconfined process"
fi
