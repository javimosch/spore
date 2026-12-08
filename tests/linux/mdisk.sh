#!/usr/bin/env bash
# mdisk.sh SUPDIR FETCHED CASE [on|off]: several virtio disks (rules approved 2026-12-08)
#   four on|off  four disks --disk --disk --disk-ro --disk-ro: vda..vdd show their own
#                marker; writes reach files 1 and 2; writes to 3 and 4 fail in the guest
#                and leave those files unchanged
#   five         a fifth disk is a usage refusal (exit 80) before boot
#                and the report's disks list holds each disk's own counters, summing
#                to the disk_* fields (rules A-D, 2026-12-08)
#   same on|off  the same file twice read-write is refused by the lock (exit 93, bad_disk)
#   mixed on|off the same file read-write and read-only, in either order: exit 93,
#                "disk is in use" (isolation once gave "Read-only file system")
#   leak on|off  a disk refused in each of 5 --repeat runs leaves fd_growth 0
#                (v0.1.4 left 8: the disks opened before it stayed open)
set -uo pipefail
B=$(realpath "$1"); F=$(realpath "$2"); mode=$3; iso=${4:-on}
case $iso in on|off) ;; *) echo "isolate must be on or off" >&2; exit 2 ;; esac
t=$(mktemp -d); trap 'rm -rf "$t"' EXIT
nonce=$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n')
mk_initrd() {
  r=$t/root; mkdir -p $r/bin $r/proc $r/sys $r/dev
  cp $F/x/usr/bin/busybox $r/bin/busybox
  for a in sh mount echo head dd ls reboot printf cat grep; do ln -s busybox $r/bin/$a; done
  cat > $r/init <<'EOF'
#!/bin/sh
mount -t proc p /proc; mount -t sysfs s /sys; mount -t devtmpfs d /dev
echo "BLOCK $(ls /sys/block | grep vd)"
for d in vda vdb vdc vdd; do echo "R $d $(head -c 18 /dev/$d)"; echo "RO $d $(cat /sys/block/$d/ro)"; done
for d in vda vdb vdc vdd; do
  if printf "W-$d-OK" | dd of=/dev/$d bs=512 seek=1 conv=fsync 2>/dev/null; then echo "WOK $d"; else echo "WFAIL $d"; fi
done
echo MDISK-DONE
reboot -f
EOF
  chmod 755 $r/init
  (cd $r && find . | LC_ALL=C sort | cpio -o -H newc --quiet -R 0:0) | gzip -n > $t/initrd.gz
}
img() { # img N: 1 MiB image, sector 0 starts with DISKn-<nonce>
  truncate -s 1M $t/d$1.img; printf "DISK$1-$nonce" | dd of=$t/d$1.img conv=notrunc 2>/dev/null
}
CMD="console=ttyS0 reboot=k panic=-1 acpi=off pci=off random.trust_cpu=on virtio_mmio.device=4K@0xd0000000:5 virtio_mmio.device=4K@0xd0002000:9 virtio_mmio.device=4K@0xd0003000:10 virtio_mmio.device=4K@0xd0004000:11"
K=$F/x/boot/vmlinuz-6.8.0-151-generic
fail() { echo "FAIL $*"; exit 1; }
case $mode in
four)
  mk_initrd; for n in 1 2 3 4; do img $n; done
  sha3=$(sha256sum < $t/d3.img); sha4=$(sha256sum < $t/d4.img)
  echo MDISK-DONE > $t/expect
  # a good run takes about 2 s; a hang must fail inside the 30 s step
  $B/spore $K --initrd $t/initrd.gz --cmdline "$CMD" --report $t/r.json --expect-file $t/expect --isolate $iso --timeout-ms 10000 \
    --disk $t/d1.img --disk $t/d2.img --disk-ro $t/d3.img --disk-ro $t/d4.img < /dev/null > $t/out 2>&1
  code=$?
  tr -d '\r' < $t/out | grep -E '^(BLOCK|R |RO |WOK|WFAIL)'
  echo "exit $code report: $(cat $t/r.json | head -c 400)"
  [ $code = 0 ] || fail "spore exit $code"
  o=$(tr -d '\r' < $t/out)
  i=1; for d in vda vdb vdc vdd; do
    echo "$o" | grep -q "^R $d DISK$i-$nonce" || fail "rule 1: $d does not show DISK$i"; i=$((i+1)); done
  echo "$o" | grep -q "^WOK vda" && echo "$o" | grep -q "^WOK vdb" || fail "rule 2: rw write failed in guest"
  # the guest must be told: read-only disks show ro 1, the others ro 0
  for x in "vda 0" "vdb 0" "vdc 1" "vdd 1"; do echo "$o" | grep -q "^RO $x\$" || fail "rule 2: guest does not see ro flag (${x% *})"; done
  echo "$o" | grep -q "^WFAIL vdc" && echo "$o" | grep -q "^WFAIL vdd" || fail "rule 2: ro write not refused in guest"
  [ "$(dd if=$t/d1.img bs=1 skip=512 count=8 2>/dev/null)" = "W-vda-OK" ] || fail "rule 2: d1 lacks write"
  [ "$(dd if=$t/d2.img bs=1 skip=512 count=8 2>/dev/null)" = "W-vdb-OK" ] || fail "rule 2: d2 lacks write"
  [ "$(sha256sum < $t/d3.img)" = "$sha3" ] && [ "$(sha256sum < $t/d4.img)" = "$sha4" ] || fail "rule 2: ro file changed"
  python3 - $t/r.json <<'PY' || fail "per-disk counters"
import json, sys
r = json.load(open(sys.argv[1])); d = r["disks"]
assert [x["disk"] for x in d] == [0, 1, 2, 3] and [x["read_only"] for x in d] == [False, False, True, True], d
for k in ("reads", "writes", "flushes", "io_errors", "refused", "bad_access", "irqs"):
    assert r["disk_" + k] == sum(x[k] for x in d), k
assert d[0]["writes"] > 0 and d[1]["writes"] > 0 and d[2]["writes"] == 0 and d[3]["writes"] == 0, d
assert d[0]["flushes"] > 0 and d[1]["flushes"] > 0 and d[2]["flushes"] == 0 and d[3]["flushes"] == 0, d
assert all(x["reads"] > 0 for x in d), d
assert all(x["io_errors"] == 0 and x["bad_access"] == 0 for x in d), d
PY
  echo "PASS four disks, isolate $iso" ;;
five)
  for n in 1 2 3 4 5; do img $n; done
  $B/spore $K --report $t/r.json --timeout-ms 5000 --disk $t/d1.img --disk $t/d2.img --disk $t/d3.img --disk $t/d4.img --disk $t/d5.img < /dev/null > $t/out 2>&1
  code=$?; echo "exit $code: $(head -c 300 $t/r.json 2>/dev/null) $(head -c 200 $t/out)"
  grep -q '"usage"' $t/r.json $t/out 2>/dev/null && grep -q "at most 4 disks" $t/r.json $t/out 2>/dev/null || fail "rule 3"
  grep -q '"ran_ms":[1-9]' $t/r.json 2>/dev/null && fail "rule 3: guest ran"
  grep -q '"disks":\[\]' $t/r.json || fail "refused run: disks not empty"
  echo "PASS fifth disk refused" ;;
same)
  # a hard link: another path to the same file, so only the lock can see it
  mk_initrd; img 1; ln $t/d1.img $t/d1-link.img; echo MDISK-DONE > $t/expect
  $B/spore $K --initrd $t/initrd.gz --cmdline "$CMD" --report $t/r.json --expect-file $t/expect --isolate $iso \
    --disk $t/d1.img --disk $t/d1-link.img < /dev/null > $t/out 2>&1
  code=$?; echo "exit $code: $(head -c 300 $t/r.json)"
  [ $code = 93 ] && grep -q '"detail":"disk is in use: Resource temporarily unavailable"' $t/r.json || fail "rule 4: same file twice rw not refused by the lock"
  echo "PASS same file twice refused, isolate $iso" ;;
mixed)
  img 1
  for order in "--disk $t/d1.img --disk-ro $t/d1.img" "--disk-ro $t/d1.img --disk $t/d1.img"; do
    rm -f $t/r.json
    $B/spore $K --report $t/r.json --isolate $iso $order < /dev/null > $t/out 2>&1
    code=$?; echo "exit $code: $(grep -o '"status":"[a-z_]*","detail":"[^"]*"' $t/r.json)"
    [ $code = 93 ] && grep -q '"detail":"disk is in use' $t/r.json || fail "same file read-write and read-only: not refused as in use ($order)"
  done
  echo "PASS same file read-write and read-only refused as in use, isolate $iso" ;;
leak)
  # two read-only disks (shared locks, so a leaked descriptor cannot block the
  # next run) and a third that is refused: no descriptor may stay open per run
  img 1; img 2; truncate -s 1000 $t/odd.img
  $B/spore $K --report $t/r.json --isolate $iso --repeat 5 --disk-ro $t/d1.img --disk-ro $t/d2.img --disk-ro $t/odd.img < /dev/null > $t/out 2>&1
  code=$?; echo "exit $code: $(grep -o '"status":"[a-z_]*"\|"runs":[0-9]*\|"fd_growth":-\?[0-9]*' $t/r.json | tr '\n' ' ')"
  [ $code = 93 ] && grep -q '"runs":5' $t/r.json && grep -q '"fd_growth":0,' $t/r.json || fail "refused disk leaves descriptors open"
  echo "PASS refused disk leaves no descriptor, isolate $iso" ;;
*) echo "unknown case $mode" >&2; exit 2 ;;
esac
