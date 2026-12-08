#!/bin/bash
# tests/iso/staging.sh B W CASE: one isolated run must leave no
# /tmp/spore-iso-* directory behind. CASE: end (a run that ends by itself),
# fail (bad image), term, kill (SIGKILL of the spore process), group (SIGKILL
# of its whole process group). Needs a /tmp of its own (a container) and the
# Linux serial work directory. Control: v0.1.1 leaves one in every case.
set -u
B=$1; W=$2; K=$W/serial/vmlinuz; I=$W/serial/initramfs.gz
cd /tmp
n() { ls -d /tmp/spore-iso-* 2>/dev/null | wc -l; }
[ "$(n)" = 0 ] || { echo "FAIL $3: /tmp already holds staging directories"; exit 1; }
args="$K --initrd $I --cmdline console=ttyS0 --report /tmp/staging-report.json"
started() { for i in $(seq 50); do [ "$(n)" -gt 0 ] && return 0; sleep 0.1; done; return 1; }
during=1
case $3 in
 end)  $B/spore $args --timeout-ms 3000 >/dev/null 2>&1 ;;
 fail) $B/spore $I --cmdline x --report /tmp/staging-report.json >/dev/null 2>&1 ;;
 term|kill)
   sleep 20 | $B/spore $args --timeout-ms 20000 >/dev/null 2>&1 &
   started || during=0; sleep 0.5; p=$(pgrep -o -x spore)
   kill -$( [ $3 = term ] && echo TERM || echo KILL ) $p
   for i in $(seq 30); do kill -0 $p 2>/dev/null || break; sleep 0.1; done ;;
 group)
   setsid bash -c "sleep 20 | $B/spore $args --timeout-ms 20000 >/dev/null 2>&1 & for i in \$(seq 50); do ls -d /tmp/spore-iso-* >/dev/null 2>&1 && break; sleep 0.1; done; sleep 0.5; kill -KILL -\$\$" ;;
 *) echo "usage: staging.sh B W end|fail|term|kill|group"; exit 2 ;;
esac
sleep 1
left=$(n); procs=$(pgrep -c -x spore)
if [ $during = 0 ]; then echo "FAIL $3: the run never made a staging directory (the check would see nothing)"; exit 1; fi
if [ "$left" != 0 ] || [ "$procs" != 0 ]; then echo "FAIL $3: $left staging directories and $procs spore processes left"; exit 1; fi
echo "PASS $3: no staging directory or spore process left"
