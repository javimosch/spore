#!/bin/sh
# Wait (at most 24 s) until no test VM of ours is running. A cut-off test leaves
# its VM until that VM's own 28 s timer fires; starting early hits its disk lock.
i=0
while pgrep -x qemu-system-x86 >/dev/null || pgrep -x spore >/dev/null; do
  i=$((i+1)); [ $i -gt 48 ] && { echo "a test VM is still running"; exit 1; }
  sleep 0.5
done
echo idle
