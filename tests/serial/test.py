#!/usr/bin/env python3
"""The serial port, loader and verdict with small guests (no Linux).
usage: test.py [builddir] [cases|cycles]. The first failure stops."""
import json, os, select, struct, subprocess, sys, tempfile, time

b = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build")
group = sys.argv[2] if len(sys.argv) > 2 else "cases"
tmp = tempfile.TemporaryDirectory()
count = 0

def tmpfile(n, data):
    p = os.path.join(tmp.name, n)
    open(p, "wb").write(data)
    return p

def run(name, image, args, expect, send, cap):
    rep = os.path.join(tmp.name, "report.json")
    if os.path.exists(rep):
        os.remove(rep)
    argv = [b + "/spore", image, "--report", rep, "--ram-mib", "64"] + args
    if expect is not None:
        argv += ["--expect-file", tmpfile("expect", ("\n".join(expect) + "\n").encode())]
    p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0)
    out, end = bytearray(), time.time() + cap
    pending, sending = memoryview(send), False
    try:
        while True:
            if time.time() > end:
                sys.exit("FAIL %s: still running after %d s, output %r" % (name, cap, bytes(out[-200:])))
            sending = sending or b"SEND\n" in out
            w = [p.stdin] if sending and pending else []
            r, w, _ = select.select([p.stdout], w, [], 0.2)
            if w:
                pending = pending[os.write(p.stdin.fileno(), pending[:512]):]
            if r:
                chunk = os.read(p.stdout.fileno(), 65536)
                if not chunk:
                    break
                out += chunk
        p.wait(timeout=2)
    finally:
        if p.poll() is None:
            p.kill(); p.wait()
    try:
        return p.returncode, json.load(open(rep)), bytes(out)
    except (OSError, ValueError):
        sys.exit("FAIL %s: exit %d, no report %r" % (name, p.returncode, p.stderr.read()[-300:]))

def check(name, want_exit, guest, args=[], expect=("PASS",), send=b"", cap=5, output=None, **want):
    global count
    image = guest if "/" in guest else "%s/guests/serial/%s.img" % (b, guest)
    code, j, out = run(name, image, args, None if expect is None else list(expect), send, cap)
    if code != want_exit:
        sys.exit("FAIL %s: exit %d want %d: %s output %r" % (name, code, want_exit, j, out[-200:]))
    for k, v in want.items():
        if not (v(j[k]) if callable(v) else j[k] == v):
            sys.exit("FAIL %s: %s = %r (%s) output %r" % (name, k, j[k], j["detail"], out[-200:]))
    if output is not None and out != output:
        sys.exit("FAIL %s: output %r" % (name, out[:300]))
    count += 1
    return j

def has(*words):
    return lambda d: all(w in d for w in words)

pattern = lambda n: bytes(i % 256 for i in range(n))
initrd = tmpfile("rd", b"RD!!" + b"\0" * 4092)

if group == "cases":
    check("reboot-alone", 98, "rebootonly", status="guest_error", detail=has("0 of 1"))
    check("entry-state", 0, "entry", ["--cmdline", "abc", "--initrd", initrd], status="ok")
    check("entry-wrong-cmdline", 98, "entry", ["--cmdline", "xyz", "--initrd", initrd])
    check("registers", 0, "regs", status="ok", output=b"PASS\n", unknown_ports="")
    check("interrupt-identify", 0, "iir", status="ok", output=b"\nPASS\n")
    check("transmit-interrupts", 0, "irqtx", status="ok", output=b"." * 40 + b"\nPASS\n", irq_raises=lambda n: n >= 40)
    check("receive-interrupts", 0, "irqrx", send=pattern(1000), status="ok", output=b"SEND\nPASS\n")
    for name, guest in (("batch-loopback", "batchloop"), ("batch-divisor", "batchdlab"), ("batch-fifo-clear", "batchfcr")):
        check(name, 0, guest, send=pattern(8), status="ok", output=b"SEND\nPASS\n")
    check("slow-reader", 0, "slow", send=pattern(3000), status="ok", output=b"SEND\nPASS\n")
    check("unknown-ports", 0, "ports", status="ok", unknown_ports="0070:r1w0 0080:r0w1 0cfc:r1w0", keyboard_commands=1)
    check("panic-then-reboot", 97, "panic", expect=["x"], status="guest_panic", detail=has("Kernel panic"))
    check("bug-line-before-pass", 97, "bug", status="guest_panic")
    check("reboot-nothing-expected", 98, "rebootonly", expect=None, status="guest_error")
    check("reboot-before-last-line", 98, "regs", expect=["PASS", "later"], status="guest_error", detail=has("1 of 2", "later"))
    check("stale-marker", 98, "regs", expect=["@new E PASS"], status="guest_error")
    check("part-of-a-line", 98, "regs", expect=["PAS"], status="guest_error")
    check("hang", 105, "hang", ["--timeout-ms", "300"], status="timeout")
    check("deadline-in-output", 105, "flood", ["--timeout-ms", "300", "--max-output", "67108864"], status="timeout")
    check("output-limit", 96, "flood", ["--max-output", "100"], status="output_limit", output=b"A" * 100)
    check("wild-write", 91, "wild", status="bad_memory", detail=has("1073741824"))
    check("triple-fault", 99, "triple", status="shutdown")

    good = open(b + "/guests/serial/regs.img", "rb").read()
    def patched(off, value, fmt="<I"):
        d = bytearray(good); struct.pack_into(fmt, d, off, value); return bytes(d)
    def refused(name, data, words, args=[]):
        check(name, 92, tmpfile(name + ".img", data), args, status="bad_image", detail=has(words))
    refused("not-bzimage", b"x" * 4096, "no boot flag")
    refused("too-short", good[:100], "too short")
    refused("old-protocol", patched(0x206, 0x0200, "<H"), "older")
    refused("not-loaded-high", patched(0x211, 0, "<B"), "loaded high")
    refused("truncated", good[:-16], "truncated")
    refused("header-length", patched(0x201, 0x10, "<B"), "setup header")
    refused("kernel-too-big", patched(0x260, 0x7F000000), "kernel needs memory")
    refused("initrd-too-big", good, "does not fit", ["--initrd", tmpfile("bigrd", b"\0" * (63 * 1048576))])
    check("missing-kernel", 92, tmp.name + "/none.img", status="bad_image")
    check("missing-initrd", 92, "regs", ["--initrd", tmp.name + "/none"], status="bad_image")
    check("no-device", 94, "regs", ["--device", tmp.name + "/none"], status="setup_error")
    check("bad-option", 80, "regs", ["--nope", "1"], status="usage")
else:
    for guest in ("irqtx", "regs"):
        check("cycles-" + guest, 0, guest, ["--repeat", "200", "--timeout-ms", "2000"], cap=22, status="ok", runs=200,
              fd_growth=0, kvm_maps=0, thread_growth=0, vm_growth_kib=lambda n: n < 65536)
print("ok: %d cases" % count)
