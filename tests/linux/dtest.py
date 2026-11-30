#!/usr/bin/env python3
"""Linux with the disk. usage: dtest.py WORK SUPDIR CASE [ARGS]
persist KIND BOOT            one boot under the supervisor (boot 1 makes a fresh image)
cross ours-qemu|qemu-ours    boot 1 on one side, boot 2 on the other (short)
rounds N                     N two-boot short rounds"""
import hashlib, json, os, re, secrets, select, shutil, signal, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dwork, dref, hostdisk

CMDLINE = dref.BASE + " virtio_mmio.device=4K@0xd0000000:5"

def sup_argv(work, sup, d, nonce, todo, disk, flag="--disk", extra=[]):
    open(d + "/expect", "w").write("\n".join(dwork.markers(nonce, todo)) + "\n")
    return [sup + "/spore", work + "/vmlinuz", "--initrd", work + "/initramfs.gz", "--cmdline", CMDLINE,
            "--report", d + "/report.json", "--expect-file", d + "/expect", flag, disk] + extra

def sup_run(work, sup, todo, disk, flag="--disk", tag="last", limit=26, wrap=[]):
    """One boot that must succeed. Returns (report, answers)."""
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        try:
            answers, code, err, out = dwork.run(wrap + sup_argv(work, sup, d, nonce, todo, disk, flag), nonce, todo, limit)
        except dwork.Failed as e:
            rep = open(d + "/report.json").read() if os.path.exists(d + "/report.json") else "(no report)"
            raise dwork.Failed("%s\nreport: %s" % (e, rep))
        open(work + "/tools/sup-%s.log" % tag, "wb").write(out)
        rep = json.load(open(d + "/report.json"))
    if code != 0 or rep["status"] != "ok":
        raise dwork.Failed("exit %d %r %r" % (code, rep, err[-300:]))
    with open(work + "/tools/ports.txt", "a") as f:
        f.write(rep["unknown_ports"] + "\n")
    return rep, answers

def sup_boot(work, sup, image, kind, boot):
    """A workload boot with every check of rule 1."""
    rep, answers = sup_run(work, sup, dwork.steps(kind, boot), image, tag="%s-%d" % (kind, boot))
    want = (dwork.after_boot1 if boot == 1 else dwork.after_boot2)(kind)
    bad = hostdisk.verify(image, want)
    if bad:
        raise dwork.Failed("host check after boot %d: %s" % (boot, bad))
    if rep["disk_flushes"] == 0 or rep["disk_writes"] == 0 and boot == 1:
        raise dwork.Failed("no flushes or no writes: %r" % rep)
    if rep["disk_io_errors"] or rep["disk_refused"] or rep["disk_bad_access"]:
        raise dwork.Failed("device complaints: %r" % rep)
    return rep

def say(kind, boot, rep):
    print("PASS supervisor %s boot %d: workload, e2fsck and host hashes; %d reads, %d writes, %d flushes, %d interrupts" % (
        kind, boot, rep["disk_reads"], rep["disk_writes"], rep["disk_flushes"], rep["disk_irqs"]))

SECTORS = hostdisk.SIZE // 512

def ex(name, command, want):
    return (name, command, dwork.exactly(want))

def raw(work, sup):
    """Rule 3: the whole device, without a filesystem."""
    image = work + "/tools/raw.img"
    with open(image, "wb") as f:
        f.truncate(hostdisk.SIZE)
    pat = dwork.lines(524288)                      # 32 MiB
    digest = hashlib.sha256(pat).hexdigest()
    todo = [ex("size", "cat /sys/block/vda/size", str(SECTORS)),
            ex("write", dwork.awk_lines(524288) + " > /tmp/p && dd if=/tmp/p of=/dev/vda bs=1M conv=fsync 2>/dev/null && echo ok", "ok"),
            ex("read", "rm /tmp/p; echo 3 > /proc/sys/vm/drop_caches; dd if=/dev/vda bs=1M count=32 2>/dev/null | sha256sum", digest + "  -"),
            ex("first", "awk 'BEGIN{for(i=0;i<512;i++)printf \"F\"}' > /tmp/f && dd if=/tmp/f of=/dev/vda bs=512 count=1 conv=fsync 2>/dev/null && echo ok", "ok"),
            ex("last", "awk 'BEGIN{for(i=0;i<512;i++)printf \"L\"}' > /tmp/l && dd if=/tmp/l of=/dev/vda bs=512 seek=%d count=1 conv=fsync 2>/dev/null && echo ok" % (SECTORS - 1), "ok"),
            ex("readback", "echo 3 > /proc/sys/vm/drop_caches; dd if=/dev/vda bs=512 skip=%d count=1 2>/dev/null | cmp - /tmp/l && dd if=/dev/vda bs=512 count=1 2>/dev/null | cmp - /tmp/f && echo ok" % (SECTORS - 1), "ok"),
            ex("write-past-end", "dd if=/tmp/l of=/dev/vda bs=512 seek=%d count=1 conv=fsync >/dev/null 2>&1 || echo refused" % SECTORS, "refused"),
            ex("read-past-end", "dd if=/dev/vda bs=512 skip=%d count=1 2>/dev/null | wc -c" % SECTORS, "0")]
    rep, _ = sup_run(work, sup, todo, image, tag="raw")
    want = bytearray(hostdisk.SIZE)
    want[:len(pat)] = pat
    want[:512] = b"F" * 512
    want[-512:] = b"L" * 512
    got = open(image, "rb").read()
    if got != bytes(want):
        raise dwork.Failed("host sees different bytes (size %d)" % len(got))
    print("PASS raw: 32 MiB, first and last sector exact on both sides; past the end fails; size unchanged (%d reads, %d writes)" % (rep["disk_reads"], rep["disk_writes"]))

def readonly(work, sup):
    image = work + "/tools/ro.img"
    hostdisk.make(image)
    os.chmod(image, 0o644)
    before = hostdisk.sha(image)
    todo = [ex("flag", "cat /sys/block/vda/ro", "1"),
            ex("mount", "mount -t ext4 -o ro /dev/vda /mnt && echo ok", "ok"),
            ex("read", "cat /mnt/seed.txt", hostdisk.SEED.decode().strip()),
            ex("create", "touch_=x; (echo x > /mnt/new) 2>/dev/null || echo refused", "refused"),
            ex("remount", "mount -o remount,rw /mnt 2>/dev/null || echo refused", "refused"),
            ex("raw-write", "umount /mnt && { dd if=/dev/zero of=/dev/vda bs=512 count=1 conv=fsync >/dev/null 2>&1 || echo refused; }", "refused")]
    trace = work + "/tools/ro.trace"
    rep, _ = sup_run(work, sup, todo, image, flag="--disk-ro", tag="ro", wrap=["strace", "-f", "-o", trace, "-e", "trace=openat", "-P", image])
    opens = [l for l in open(trace) if "openat(" in l]
    if not opens or any("O_RDONLY" not in l or "O_RDWR" in l or "O_WRONLY" in l for l in opens):
        raise dwork.Failed("the file was not opened read only: %r" % opens)
    if hostdisk.sha(image) != before or rep["disk_writes"] != 0:
        raise dwork.Failed("the read-only image changed")
    print("PASS read-only: guest reads; create, remount and raw write fail; file opened O_RDONLY; hash unchanged")

TRACE = re.compile(r"^(\d+)\s+(fdatasync|pwrite64|ioctl)\((\d+)<([^>]*)>(?:, (\w+))?")

def flush_order(work, sup):
    """Rule 5: in a system call trace, each fdatasync on the disk returns, and
    the next thing the device does is raise its interrupt."""
    image, trace = work + "/tools/flush.img", work + "/tools/flush.trace"
    hostdisk.make(image)
    rep, _ = sup_run(work, sup, dwork.steps("short", 1), image, tag="flush",
                     wrap=["strace", "-f", "-y", "-o", trace, "-e", "trace=fdatasync,pwrite64,ioctl"])
    events, unfinished = [], 0
    for line in open(trace):
        if "unfinished" in line and "fdatasync" in line:
            unfinished += 1
        m = TRACE.match(line)
        if not m:
            continue
        pid, call, fd, path, arg = m.groups()
        if call in ("fdatasync", "pwrite64") and path.endswith("flush.img"):
            events.append((call, line.rstrip()))
        elif call == "ioctl" and arg == "KVM_IRQ_LINE" and int(fd) >= 100:
            events.append(("irq", line.rstrip()))
    syncs = [i for i, e in enumerate(events) if e[0] == "fdatasync"]
    if not syncs or len(syncs) != rep["disk_flushes"] or unfinished:
        raise dwork.Failed("%d flushes reported, %d fdatasync calls traced, %d interrupted" % (rep["disk_flushes"], len(syncs), unfinished))
    for i in syncs:
        if not events[i][1].endswith("= 0") or i + 1 >= len(events) or events[i + 1][0] != "irq":
            raise dwork.Failed("after an fdatasync came %r" % [e[1][:90] for e in events[i:i + 3]])
    print("PASS flush order: %d guest flushes, %d fdatasync calls, each returned 0 and was followed by the disk's interrupt call" % (rep["disk_flushes"], len(syncs)))

def fault(work, sup, what):
    """Rule 5: a failing fdatasync or pwrite must reach the guest. `none` is the
    control: the same steps with nothing forced must report no error."""
    image = work + "/tools/fault.img"
    with open(image, "wb") as f:
        f.truncate(hostdisk.SIZE)
    wrap = [] if what == "none" else ["strace", "-f", "-o", "/dev/null", "-P", image, "-e", "trace=" + what, "-e", "inject=" + what + ":error=EIO"]
    got = {}
    keep = lambda key: (lambda text: got.__setitem__(key, text))
    todo = [("write", "dd if=/dev/zero of=/dev/vda bs=4096 count=4 conv=fsync >/dev/null 2>&1; echo $?", keep("exit")),
            ("log", "dmesg | grep -c 'I/O error'", keep("errors"))]
    rep, _ = sup_run(work, sup, todo, image, tag="fault", wrap=wrap)
    failed = got["exit"] != "0"
    if what == "none":
        if failed or got["errors"] != "0" or rep["disk_io_errors"]:
            raise dwork.Failed("control saw errors: %r %r" % (got, rep))
    elif not (failed and int(got["errors"]) > 0 and rep["disk_io_errors"] > 0):
        raise dwork.Failed("the forced %s failure did not reach the guest: %r %r" % (what, got, rep))
    print("PASS fault %s: dd exit %s, guest I/O error lines %s, device errors %d" % (what, got["exit"], got["errors"], rep["disk_io_errors"]))

def fault_workload(work, sup, what):
    """With the failure forced, the persistence workload must not succeed. A
    failure counts only if the guest booted, a workload STEP failed, and strace
    shows it really forced the call."""
    image, trace = work + "/tools/fault.img", work + "/tools/fault.trace"
    hostdisk.make(image)
    try:
        sup_run(work, sup, dwork.steps("short", 1), image, tag="faultwork", limit=22,
                wrap=["strace", "-f", "-o", trace, "-P", image, "-e", "trace=" + what, "-e", "inject=" + what + ":error=EIO"])
    except dwork.Failed as e:
        why = str(e).split("\n")[0]
        forced = open(trace).read().count("(INJECTED)")
        if not why.startswith("step ") or forced == 0:
            raise dwork.Failed("failed for the wrong reason (%d calls forced): %s" % (forced, why[:300]))
        print("PASS workload with %s forced to fail: %d calls forced; not successful: %s" % (what, forced, why[:200]))
        return
    raise dwork.Failed("the workload succeeded although every %s failed" % what)

def kill_trial(work, sup, trial):
    """Rule 6. Returns (needed_recovery, writing_rounds_seen)."""
    image = work + "/tools/kill-%d.img" % trial
    hostdisk.make(image)
    keep = {("acked/f%d" % i): dwork.lines(1024 + i) for i in range(20)}
    makeall = "mkdir /mnt/acked && i=0; while [ $i -lt 20 ]; do awk -v n=$((1024+i)) 'BEGIN{for(i=0;i<n;i++)printf \"%063d\\n\",i}' > /mnt/acked/f$i; i=$((i+1)); done; sync && echo ok"
    first = [ex("mount", "mount -t ext4 /dev/vda /mnt && echo ok", "ok"), ex("acked", makeall, "ok")]
    delay = (trial * 7 % 20) * 0.06                # 0 to 1.14 s, each trial its own
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        vm = dwork.VM(sup_argv(work, sup, d, nonce, first, image), 22)
        try:
            vm.until(b"READY\n")
            for step in first:
                dwork.do_step(vm, nonce, step)
            vm.send(b"i=0; while :; do dd if=/dev/urandom of=/mnt/junk$((i%8)) bs=64k count=16 2>/dev/null; echo W$i; sync; i=$((i+1)); done\n")
            vm.until(b"W0\n")                      # it is writing
            end = time.time() + delay
            while time.time() < end:
                if select.select([vm.p.stdout], [], [], max(0, end - time.time()))[0]:
                    vm.buf += os.read(vm.p.stdout.fileno(), 65536)
            if vm.p.poll() is not None:
                raise dwork.Failed("the supervisor ended before the kill")
            vm.p.send_signal(signal.SIGKILL)
            vm.p.wait()
            rounds = bytes(vm.buf).count(b"\nW")
        finally:
            dwork.close(vm)
    recovery = "needs_recovery" in subprocess.run(["dumpe2fs", "-h", image], capture_output=True, text=True).stdout
    digests = "\n".join("%s  ./%s" % (hashlib.sha256(keep[n]).hexdigest(), n) for n in sorted(keep, key=lambda p: "./" + p))
    sup_run(work, sup, [ex("mount", "mount -t ext4 /dev/vda /mnt && echo ok", "ok"),
                        ex("intact", "(cd /mnt && find ./acked -type f | sort | xargs sha256sum)", digests),
                        ex("umount", "umount /mnt && echo ok", "ok")], image, tag="kill")
    code, out = hostdisk.fsck(image)
    if code != 0:
        raise dwork.Failed("e2fsck after replay: %s" % out[-500:])
    got = hostdisk.files(image)
    for n, data in keep.items():
        if got.get(n) != data:
            raise dwork.Failed("host: acknowledged file %s lost or damaged" % n)
    os.remove(image)
    return recovery, rounds

def main():
    work, sup, case = sys.argv[1:4]
    try:
        if case == "persist":
            kind, boot = sys.argv[4], int(sys.argv[5])
            image = work + "/tools/sup-%s.img" % kind
            if boot == 1:
                hostdisk.make(image)
            t = time.time()
            say(kind, boot, sup_boot(work, sup, image, kind, boot))
            print("  whole command %.1f s (not a benchmark)" % (time.time() - t))
        elif case == "cross":
            way, image = sys.argv[4], work + "/tools/cross.img"
            hostdisk.make(image)
            if way == "ours-qemu":
                sup_boot(work, sup, image, "short", 1)
                dref.qemu_boot(work, image, "short", 2)
            else:
                dref.qemu_boot(work, image, "short", 1)
                sup_boot(work, sup, image, "short", 2)
            print("PASS cross %s: written on one side, verified and extended on the other" % way)
        elif case == "rounds":
            n, failures = int(sys.argv[4]), []
            for i in range(n):
                image = work + "/tools/round-%d.img" % os.getpid()
                try:
                    hostdisk.make(image)
                    sup_boot(work, sup, image, "short", 1)
                    sup_boot(work, sup, image, "short", 2)
                except dwork.Failed as e:
                    failures.append("round %d: %s" % (i, str(e)[:600]))
            print("rounds: %d of %d passed" % (n - len(failures), n))
            for f in failures:
                print("  " + f)
            sys.exit(1 if failures else 0)
        elif case == "raw":
            raw(work, sup)
        elif case == "readonly":
            readonly(work, sup)
        elif case == "flush-order":
            flush_order(work, sup)
        elif case == "fault":
            fault(work, sup, sys.argv[4])
        elif case == "fault-workload":
            fault_workload(work, sup, sys.argv[4])
        elif case == "kill":
            first, last, bad, recov, rounds = int(sys.argv[4]), int(sys.argv[5]), [], 0, []
            for t in range(first, last):
                try:
                    r, n = kill_trial(work, sup, t)
                    recov += r
                    rounds.append(n)
                except dwork.Failed as e:
                    bad.append("trial %d: %s" % (t, str(e)[:600]))
            print("kill: %d of %d passed; image needed journal recovery in %d; write rounds before the kill %s" % (last - first - len(bad), last - first, recov, rounds))
            for f in bad:
                print("  " + f)
            sys.exit(1 if bad else 0)
        else:
            sys.exit("unknown case")
    except dwork.Failed as e:
        sys.exit("FAIL %s: %s" % (case, e))

if __name__ == "__main__":
    main()
