#!/usr/bin/env python3
"""Real Linux under the supervisor. usage: lx_test.py WORK SUPDIR CASE [ARG]
CASE: full, short, batch (ARG short boots; port lists are appended to a file),
repeat (3 boots in one process), or a failure case (see FAILURES)."""
import json, os, secrets, select, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import workload
from reference import CMDLINE

ref_path = ""

def argv_for(sup, work, d, nonce, kind, extra=[], initrd=None):
    expect = os.path.join(d, "expect")
    open(expect, "w").write("\n".join(workload.markers(nonce, kind)) + "\n")
    a = [sup + "/spore", work + "/vmlinuz", "--report", d + "/report.json", "--expect-file", expect,
         "--cmdline", CMDLINE] + extra
    if initrd != "":
        a += ["--initrd", initrd or work + "/initramfs.gz"]
    return a

def same(step, a, b):
    if step.startswith("irq"):
        return True
    if step == "cpus":
        mem = lambda s: int(s.split()[2])
        return a.split()[0] == b.split()[0] and abs(mem(a) - mem(b)) <= 0.05 * mem(a)
    return a == b

def boot(work, sup, kind, tag="last"):
    """One boot. Returns (report, answers, times) or exits."""
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        try:
            answers, times, code, err, out = workload.run(argv_for(sup, work, d, nonce, kind), nonce, kind, 26)
        except workload.Failed as e:
            rep = open(d + "/report.json").read() if os.path.exists(d + "/report.json") else "(no report)"
            sys.exit("FAIL %s: %s\nreport: %s" % (kind, e, rep))
        open(work + "/tools/sup-%s.log" % tag, "wb").write(out)
        rep = json.load(open(d + "/report.json"))
    if code != 0 or rep["status"] != "ok" or rep["matched"] != rep["expected"]:
        sys.exit("FAIL %s: exit %d %s %r" % (kind, code, rep, err[-300:]))
    compare(kind, answers)
    return rep, answers, times

def compare(kind, answers):
    ref = json.load(open(ref_path % kind))
    if set(ref) != set(answers):
        sys.exit("FAIL %s: different steps answered" % kind)
    for k in ref:
        if not same(k, ref[k], answers[k]):
            sys.exit("FAIL %s: %s differs from QEMU: %r vs %r" % (kind, k, answers[k], ref[k]))

def batch(work, sup, n):
    failures, lists = [], []
    for i in range(n):
        try:
            rep, _, _ = boot(work, sup, "short", "batch")
            lists.append(rep["unknown_ports"])
        except SystemExit as e:
            failures.append("boot %d: %s" % (i, str(e)[:700]))
    print("batch: %d of %d passed" % (n - len(failures), n))
    for f in failures:
        print("  " + f)
    with open(work + "/tools/ports.txt", "a") as f:
        f.write("".join(l + "\n" for l in lists))
    sys.exit(1 if failures else 0)

def repeat(work, sup):
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        vm = workload.VM(argv_for(sup, work, d, nonce, "short", ["--repeat", "3"]), 27)
        try:
            for _ in range(3):
                compare("short", workload.session(vm, nonce, "short")[0])
            # keep stdin open until the exit: closing it ends the supervisor's
            # reader thread before the final thread count
            while select.select([vm.p.stdout], [], [], max(0, vm.end - time.time()))[0]:
                if not os.read(vm.p.stdout.fileno(), 65536):
                    break
            code = vm.p.wait(timeout=5)
        except workload.Failed as e:
            sys.exit("FAIL repeat: %s" % e)
        finally:
            workload.close(vm)
        j = json.load(open(d + "/report.json"))
    if not (code == 0 and j["status"] == "ok" and j["runs"] == 3 and j["fd_growth"] == 0 and j["kvm_maps"] == 0
            and j["thread_growth"] == 0 and j["vm_growth_kib"] < 65536):
        sys.exit("FAIL repeat: exit %d %r" % (code, j))
    print("PASS repeat: 3 Linux boots in one process; threads +%d, fds +%d, kvm maps %d, address space +%d KiB" % (
        j["thread_growth"], j["fd_growth"], j["kvm_maps"], j["vm_growth_kib"]))

# name: (init script or None for the normal one, extra options, initramfs?, kernel, status, words)
FAILURES = {
    "no-initramfs": (None, [], False, "real", "guest_panic", "Kernel panic"),
    "init-exits": ("exit 0", [], True, "real", "guest_panic", "Kernel panic"),
    "init-hangs": ("echo READY > /dev/console; sleep 1000", ["--timeout-ms", "8000"], True, "real", "timeout", "deadline"),
    "early-reboot": ("echo READY > /dev/console; reboot -f", [], True, "real", "guest_error", "rebooted after 1 of"),
    "deadline-in-output": ("echo READY > /dev/console; while :; do echo AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA; done > /dev/console", ["--timeout-ms", "9000"], True, "real", "timeout", "deadline"),
    "output-limit": (None, ["--max-output", "2000"], True, "real", "output_limit", "2000"),
    "not-bzimage": (None, [], True, "initramfs", "bad_image", "not a bzImage"),
    "truncated-kernel": (None, [], True, "cut", "bad_image", "truncated"),
    "kernel-does-not-fit": (None, ["--ram-mib", "64"], True, "real", "bad_image", "kernel needs memory"),
    "initramfs-does-not-fit": (None, [], "huge", "real", "bad_image", "does not fit"),
}

def failure(work, sup, name):
    init, extra, ramfs, kernel, status, words = FAILURES[name]
    with tempfile.TemporaryDirectory(dir=work + "/tools") as d:
        initrd = ""
        if ramfs == "huge":
            initrd = d + "/huge"
            with open(initrd, "wb") as f:
                f.truncate(450 * 1048576)
        elif ramfs and init is None:
            initrd = work + "/initramfs.gz"
        elif ramfs:
            open(d + "/init", "w").write("#!/bin/sh\n" + init + "\n")
            initrd = d + "/ramfs.gz"
            subprocess.run([os.path.dirname(os.path.abspath(__file__)) + "/mkinitramfs.sh", "serial",
                            work + "/x/usr/bin/busybox", initrd, d + "/init"], check=True)
        argv = argv_for(sup, work, d, "failure", "short", extra, initrd if initrd else "")
        if kernel == "initramfs":
            argv[1] = work + "/initramfs.gz"
        if kernel == "cut":
            argv[1] = d + "/cut"
            open(argv[1], "wb").write(open(work + "/vmlinuz", "rb").read()[:8 * 1048576])
        try:
            r = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, timeout=22)
        except subprocess.TimeoutExpired:
            sys.exit("FAIL %s: still running after 22 s" % name)
        j = json.load(open(d + "/report.json"))
    # a deadline "during output" only counts if output was really flowing
    flowed = name != "deadline-in-output" or (j["output_bytes"] > 100000 and r.stdout.count(b"AAAAAAAAAAAAAAAA") > 1000)
    if r.returncode == 0 or j["status"] != status or words not in j["detail"] or not flowed:
        sys.exit("FAIL %s: exit %d %r" % (name, r.returncode, j))
    print("PASS %s: %s, exit %d, %d output bytes: %s" % (name, status, r.returncode, j["output_bytes"], j["detail"][:130]))

def main():
    work, sup, kind = sys.argv[1], sys.argv[2], sys.argv[3]
    global ref_path
    ref_path = work + "/tools/ref-%s-1.json"
    if kind == "batch":
        batch(work, sup, int(sys.argv[4]))
    if kind == "repeat":
        return repeat(work, sup)
    if kind in FAILURES:
        return failure(work, sup, kind)
    rep, answers, times = boot(work, sup, kind, kind)
    print("PASS %s: %d answers equal to QEMU, %d of %d expected lines, then reboot" % (kind, len(answers), rep["matched"], rep["expected"]))
    if kind == "full":
        print("  %r irq %s -> %s; irq raised %d times" % (answers["cpus"], answers["irq1"], answers["irq2"], rep["irq_raises"]))
    print("  unknown ports: " + rep["unknown_ports"])
    print("  keyboard controller commands ignored: %d; output %d bytes" % (rep["keyboard_commands"], rep["output_bytes"]))
    print("  seconds (not a benchmark): boot %.1f, steps %.1f" % (times["boot"], sum(v for k, v in times.items() if k != "boot")))

if __name__ == "__main__":
    main()
