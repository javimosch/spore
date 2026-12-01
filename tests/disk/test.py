#!/usr/bin/env python3
"""The disk device and the disk file rules, with a small guest (no Linux).
usage: test.py [builddir] [cases|cycles]. The first failure stops."""
import fcntl, hashlib, json, os, struct, subprocess, sys, tempfile, time

b = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build")
group = sys.argv[2] if len(sys.argv) > 2 else "cases"
tmp = tempfile.TemporaryDirectory()
count = 0
RAM = 64 * 1048576
SECTORS = 2048                       # a 1 MiB test disk
DESC, AVAIL, USED, HDR, DATA, ST = 0x200000, 0x201000, 0x202000, 0x203000, 0x210000, 0x204000
NEXT, WRITE, INDIRECT = 1, 2, 4
IN, OUT, FLUSH, GET_ID = 0, 1, 4, 8
OK_, IOERR, UNSUPP = 0, 1, 2

def pattern(n, start=0):
    return bytes((start + i) % 256 for i in range(n))
ORIGINAL = b"".join(bytes([(s * 7 + i) % 256 for i in range(512)]) for s in range(SECTORS))

class Prog:
    def __init__(self):
        self.ops = []
        self.queued = 0                # requests placed on the available ring
        self.next_desc = 0
        self.num = 8
    def op(self, code, a=0, bb=0, c=0):
        self.ops.append(struct.pack("<IIII", code, a & 0xFFFFFFFF, bb & 0xFFFFFFFF, c & 0xFFFFFFFF))
        return self
    def w32(self, addr, v): return self.op(1, addr, v)
    def reg(self, off, v, width=4): return self.op(2, off, width, v)
    def read(self, off, width=4): return self.op(3, off, width)
    def dump(self, addr, n): return self.op(4, addr, n)
    def wait16(self, addr, v): return self.op(5, addr, v)
    def fill(self, addr, n, start): return self.op(6, addr, start, n)
    def irq_wait(self, n): return self.op(7, n)
    def hang(self): return self.op(8)
    def init(self, num=8, features=1 << 9, desc=DESC, avail=AVAIL, used=USED, ok=True):
        self.num, self.queued = num, 0
        for a in (AVAIL, USED):
            self.w32(a, 0)
        self.reg(0x70, 0).reg(0x70, 1).reg(0x70, 3)
        self.reg(0x24, 0).reg(0x20, features).reg(0x24, 1).reg(0x20, 1)
        self.reg(0x70, 11)
        self.reg(0x30, 0).reg(0x38, num)
        for off, v in ((0x80, desc), (0x90, avail), (0xA0, used)):
            self.reg(off, v).reg(off + 4, v >> 32)
        self.reg(0x44, 1)
        if ok:
            self.reg(0x70, 15)
        return self
    def descriptor(self, i, addr, length, flags, nxt=0):
        d = DESC + 16 * i
        return self.w32(d, addr).w32(d + 4, addr >> 32).w32(d + 8, length).w32(d + 12, (flags & 0xFFFF) | (nxt << 16))
    def header(self, kind, sector, at=HDR):
        return self.w32(at, kind).w32(at + 4, 0).w32(at + 8, sector).w32(at + 12, sector >> 32)
    def chain(self, parts, first=0):
        """parts: [(addr, length, writable)] linked in order from descriptor `first`."""
        for k, (addr, length, w) in enumerate(parts):
            last = k == len(parts) - 1
            self.descriptor(first + k, addr, length, (0 if last else NEXT) | (WRITE if w else 0), first + k + 1)
        return self
    def avail_ring(self, heads_so_far):
        """publish the ring: entry i holds heads_so_far[i]"""
        ring = list(heads_so_far)[-self.num:]
        base = len(heads_so_far) - len(ring)
        slots = [0] * self.num
        for k, h in enumerate(ring):
            slots[(base + k) % self.num] = h
        for j in range(0, self.num, 2):
            self.w32(AVAIL + 4 + 2 * j, slots[j] | (slots[j + 1] << 16))
        return self.w32(AVAIL, len(heads_so_far) << 16)
    def submit(self, heads, notify=True):
        self.avail_ring(heads)
        if notify:
            self.reg(0x50, 0)
        return self
    def request(self, kind, sector, data=None, length=512, wait=True, heads=None):
        """the usual three-part request at descriptors 0..2; status is dumped"""
        self.header(kind, sector).w32(ST, 0xEE)
        parts = [(HDR, 16, False)]
        if data is not None:
            parts.append((data, length, kind in (IN, GET_ID)))
        parts.append((ST, 1, True))
        self.chain(parts)
        self.queued += 1
        self.submit([0] * self.queued)
        if wait:
            self.wait16(USED + 2, self.queued).dump(ST, 1)
        return self
    def blob(self):
        return b"".join(self.ops) + struct.pack("<IIII", 0, 0, 0, 0)

def tmpfile(name, data):
    p = os.path.join(tmp.name, name)
    open(p, "wb").write(data)
    return p

def new_disk(name="disk.img", data=ORIGINAL):
    return tmpfile(name, data)

def run(name, prog, disk, extra=[], cap=6, disk_flag="--disk", expect="PASS", wrap=[]):
    rep = os.path.join(tmp.name, "report.json")
    if os.path.exists(rep):
        os.remove(rep)
    argv = [b + "/spore", b + "/guests/disk/prog.img", "--report", rep, "--ram-mib", "64", "--initrd", tmpfile("prog", prog.blob()),
            "--expect-file", tmpfile("expect", (expect + "\n").encode()), "--timeout-ms", "3000"] + extra
    if disk is not None:
        argv += [disk_flag, disk]
    try:
        r = subprocess.run(wrap + argv, stdin=subprocess.PIPE, capture_output=True, timeout=cap)
    except subprocess.TimeoutExpired:
        sys.exit("FAIL %s: still running after %d s" % (name, cap))
    try:
        return r.returncode, json.load(open(rep)), r.stdout.decode("latin-1")
    except (OSError, ValueError):
        sys.exit("FAIL %s: exit %d, no report %r" % (name, r.returncode, r.stderr[-400:]))

def fail(name, why, j=None, out=""):
    sys.exit("FAIL %s: %s %s %r" % (name, why, json.dumps(j)[:500] if j else "", out[-300:]))

def check(name, prog, lines=None, status="ok", changed={}, disk=None, size=len(ORIGINAL), detail=None, report={}, extra=[], flag="--disk", no_disk=False):
    """lines: what the guest must print before PASS. changed: {offset: bytes}
    that the disk must show; every other byte must be as it was."""
    global count
    path = None if no_disk else (disk or new_disk())
    before = None if path is None else open(path, "rb").read()
    code, j, out = run(name, prog, path, extra, disk_flag=flag)
    if j["status"] != status or (code == 0) != (status == "ok"):
        fail(name, "status %s exit %d, want %s" % (j["status"], code, status), j, out)
    if detail and detail not in j["detail"]:
        fail(name, "detail lacks %r" % detail, j, out)
    if lines is not None:
        got = out.split()
        if got[:len(lines)] != lines or (status == "ok" and got != lines + ["PASS"]):
            fail(name, "guest printed %r, want %r" % (got[:12], lines[:12]))
    if path is not None:
        want = bytearray(before)
        for off, data in changed.items():
            want[off:off + len(data)] = data
        after = open(path, "rb").read()
        if after != bytes(want):
            first = next((i for i in range(min(len(after), len(want))) if after[i] != want[i]), -1)
            fail(name, "disk differs: size %d want %d, first at %d" % (len(after), len(want), first))
    for k, v in report.items():
        if not (v(j[k]) if callable(v) else j[k] == v):
            fail(name, "%s = %r" % (k, j[k]), j)
    count += 1
    return j

def traced(name, prog, calls, disk_flag="--disk", inject=None, lines=None):
    """Run under strace. Returns the disk's system calls and its interrupt
    calls (on the duplicated descriptor, 100 or above), in order."""
    path, trace = new_disk("traced.img"), os.path.join(tmp.name, "trace")
    wrap = ["strace", "-f", "-y", "-o", trace, "-e", "trace=" + calls]
    if inject:
        wrap = ["strace", "-f", "-y", "-o", trace, "-P", path, "-e", "trace=" + inject, "-e", "inject=" + inject + ":error=EIO"]
    code, j, out = run(name, prog, path, disk_flag=disk_flag, wrap=wrap)
    if j["status"] != "ok":
        fail(name, "status %s" % j["status"], j, out)
    if lines is not None and out.split() != lines + ["PASS"]:
        fail(name, "guest printed %r, want %r" % (out.split(), lines), j)
    text = open(trace).read()
    if inject and "(INJECTED)" not in text:
        fail(name, "nothing was forced to fail", j)
    seen = []
    for line in text.splitlines():
        parts = line.split(None, 1)
        if len(parts) < 2:
            continue
        body = parts[1]
        call = body.split("(")[0]
        if call in ("fdatasync", "pwrite64") and "traced.img>" in body:
            seen.append(call)
        elif call == "openat" and '"%s"' % path in body:
            seen.append("open " + body.split(",")[2].strip().split(")")[0])
        elif call == "ioctl" and "KVM_IRQ_LINE" in body and int(body[6:].split("<")[0]) >= 100:
            seen.append("irq")
    return j, seen

def h(v): return "%08x" % v
def st(v): return "%02x" % v

def refused_disk(name, path, words, flag="--disk"):
    global count
    before = open(path, "rb").read() if os.path.isfile(path) else None
    code, j, out = run(name, Prog(), path, disk_flag=flag)
    if code != 93 or j["status"] != "bad_disk" or words not in j["detail"] or out:
        fail(name, "exit %d, want bad_disk with %r" % (code, words), j, out)
    if before is not None and open(path, "rb").read() != before:
        fail(name, "the refused file changed")
    count += 1

if group == "cases":
    p = Prog().read(0).read(4).read(8).reg(0x14, 0).read(0x10).reg(0x14, 1).read(0x10).reg(0x30, 0).read(0x34).reg(0x30, 1).read(0x34).read(0x100).read(0x104)
    check("identity", p, [h(0x74726976), h(2), h(2), h(1 << 9), h(1), h(256), h(0), h(SECTORS), h(0)], report=dict(disk_bad_access=0))
    p = Prog().read(0x100, 1).read(0x101, 1).read(0x100, 2)
    check("config-narrow-reads", p, [h(0), h(8), h(0x800)])
    p = Prog().init().read(0x70)
    check("driver-comes-up", p, [h(15)])
    p = Prog().init(features=(1 << 9) | (1 << 28), ok=False).read(0x70)
    check("unoffered-feature-refused", p, [h(3)])
    p = Prog().init().request(IN, 3, DATA).dump(DATA, 16).dump(USED, 12)
    check("read-sector", p, [st(OK_), ORIGINAL[1536:1552].hex(), (struct.pack("<HHII", 0, 1, 0, 513)).hex()], report=dict(disk_reads=1))
    p = Prog().init().fill(DATA, 512, 100).request(OUT, 5, DATA).dump(USED, 12)
    check("write-sector", p, [st(OK_), (struct.pack("<HHII", 0, 1, 0, 1)).hex()], changed={2560: pattern(512, 100)}, report=dict(disk_writes=1))
    p = Prog().init().fill(DATA, 512, 1).request(OUT, 0, DATA).fill(DATA, 512, 2).request(OUT, SECTORS - 1, DATA).request(IN, SECTORS - 1, DATA).dump(DATA, 4)
    check("first-and-last-sector", p, [st(0), st(0), st(0), "02030405"], changed={0: pattern(512, 1), (SECTORS - 1) * 512: pattern(512, 2)})
    p = Prog().init().fill(DATA, 4096, 9).request(OUT, 100, DATA, 4096)
    check("eight-sectors", p, [st(OK_)], changed={51200: pattern(4096, 9)})
    check("write-past-end", Prog().init().fill(DATA, 512, 1).request(OUT, SECTORS, DATA), [st(IOERR)], report=dict(disk_refused=1, disk_writes=0))
    check("write-straddles-end", Prog().init().fill(DATA, 1024, 1).request(OUT, SECTORS - 1, DATA, 1024), [st(IOERR)])
    check("read-past-end", Prog().init().request(IN, SECTORS, DATA), [st(IOERR)])
    for nm, sector in (("sector-times-512-overflows", 1 << 55), ("sector-negative", 0xFFFFFFFFFFFFFFFF), ("sector-wraps-to-zero", 1 << 61)):
        check(nm, Prog().init().fill(DATA, 512, 1).request(OUT, sector, DATA), [st(IOERR)])
    check("partial-sector", Prog().init().fill(DATA, 512, 1).request(OUT, 1, DATA, 100), [st(IOERR)])
    check("unknown-type", Prog().init().request(99, 0), [st(UNSUPP)])
    check("flush", Prog().init().request(FLUSH, 0), [st(OK_)], report=dict(disk_flushes=1))
    j, seen = traced("data-written-before-interrupt", Prog().init().fill(DATA, 512, 1).request(OUT, 4, DATA, wait=False).irq_wait(1), "fdatasync,pwrite64,ioctl", lines=[])
    if seen[:2] != ["pwrite64", "irq"]:
        fail("data-written-before-interrupt", "calls in order: %r" % seen)
    count += 1
    j, seen = traced("flush-reaches-fdatasync", Prog().init().request(FLUSH, 0, wait=False).irq_wait(1), "fdatasync,pwrite64,ioctl", lines=[])
    if seen[:2] != ["fdatasync", "irq"]:
        fail("flush-reaches-fdatasync", "calls in order: %r" % seen)
    count += 1
    traced("flush-error-reaches-guest", Prog().init().request(FLUSH, 0), "", inject="fdatasync", lines=[st(IOERR)])
    count += 1
    traced("write-error-reaches-guest", Prog().init().fill(DATA, 512, 1).request(OUT, 4, DATA), "", inject="pwrite64", lines=[st(IOERR)])
    count += 1
    for nm, flag, mode in (("read-only-opened-read-only", "--disk-ro", "O_RDONLY"), ("writable-opened-read-write", "--disk", "O_RDWR")):
        j, seen = traced(nm, Prog().read(0), "openat", disk_flag=flag, lines=[h(0x74726976)])
        opens = [s for s in seen if s.startswith("open ")]
        if len(opens) != 1 or not opens[0].startswith("open " + mode):
            fail(nm, "opened %r" % opens)
        count += 1
    check("get-id", Prog().init().request(GET_ID, 0, DATA, 20).dump(DATA, 20), [st(OK_), (b"machina-disk" + b"\0" * 8).hex()])
    # the framing is the driver's choice: header split in two, status sharing a buffer with data
    p = Prog().init().header(IN, 2).chain([(HDR, 8, False), (HDR + 8, 8, False), (DATA, 513, True)]).submit([0]).wait16(USED + 2, 1).dump(DATA + 512, 1).dump(DATA, 8)
    check("any-framing", p, [st(0), ORIGINAL[1024:1032].hex()])
    p = Prog().init().header(OUT, 7).fill(HDR + 16, 512, 5).chain([(HDR, 16 + 512, False), (ST, 1, True)]).submit([0]).wait16(USED + 2, 1).dump(ST, 1)
    check("write-with-header-in-same-buffer", p, [st(0)], changed={3584: pattern(512, 5)})
    p = Prog().init(num=4)
    for i in range(11):                 # wraps the four-entry ring
        p.fill(DATA, 512, i).request(OUT, 10 + i, DATA)
    check("ring-wraps", p, [st(0)] * 11, changed={(10 + i) * 512: pattern(512, i) for i in range(11)}, report=dict(disk_writes=11))
    p = Prog().init().header(IN, 1).chain([(HDR, 16, False), (DATA, 512, True), (ST, 1, True)]).header(IN, 2, HDR + 32).chain([(HDR + 32, 16, False), (DATA + 1024, 512, True), (ST + 1, 1, True)], first=3).submit([0, 3]).wait16(USED + 2, 2).dump(ST, 2).dump(DATA + 1024, 4)
    check("two-requests-one-notify", p, ["0000", ORIGINAL[1024:1028].hex()])
    p = Prog().init().request(FLUSH, 0, wait=False).irq_wait(1).request(FLUSH, 0, wait=False).irq_wait(2).request(FLUSH, 0, wait=False).irq_wait(3).read(0x60)
    check("interrupt-per-request", p, [h(0)], report=dict(disk_irqs=3, disk_flushes=3))
    p = Prog().init().request(FLUSH, 0).read(0x60).reg(0x64, 1).read(0x60)
    check("interrupt-status-and-acknowledge", p, [st(0), h(1), h(0)])
    check("read-only-write-refused", Prog().init(features=(1 << 9) | (1 << 5)).reg(0x14, 0).read(0x10).fill(DATA, 512, 1).request(OUT, 4, DATA).request(IN, 4, DATA).dump(DATA, 4),
          [h((1 << 9) | (1 << 5)), st(IOERR), st(OK_), ORIGINAL[2048:2052].hex()], flag="--disk-ro", report=dict(disk_writes=0, disk_refused=1, disk_io_errors=0))

    # registers used wrongly: ignored or read as zero, and counted
    p = Prog().read(0, 1).read(0, 2).read(2, 4).read(0x200, 4).reg(0x70, 1, 1).reg(0x70, 1, 2).reg(0x100, 77).read(0x70).read(0x100).reg(0x1F0, 1)
    check("wrong-register-use", p, [h(0), h(0), h(0), h(0), h(0), h(SECTORS)], report=dict(disk_bad_access=lambda n: n >= 7))
    p = Prog().init().reg(0x70, 0).read(0x70).read(0x44).init().request(FLUSH, 0)
    check("reset-then-again", p, [h(0), h(0), st(0)])

    # broken queues end the run
    def broken(nm, prog, words):
        check(nm, prog, status="bad_device_use", detail=words, report=dict(disk_writes=0))
    def bad_chain(nm, parts, words, kind=OUT):
        broken(nm, Prog().init().header(kind, 0).chain(parts).submit([0]), words)
    bad_chain("buffer-starts-at-end-of-ram", [(HDR, 16, False), (RAM, 512, False), (ST, 1, True)], "outside memory")
    bad_chain("buffer-crosses-end-of-ram", [(HDR, 16, False), (RAM - 100, 512, False), (ST, 1, True)], "outside memory")
    bad_chain("buffer-address-high-bit", [(HDR, 16, False), (0xFFFFFFFFFFFFF000, 512, False), (ST, 1, True)], "outside memory")
    bad_chain("buffer-length-huge", [(HDR, 16, False), (DATA, 0xFFFFFFFF, False), (ST, 1, True)], "outside memory")
    bad_chain("buffer-address-plus-length-wraps", [(HDR, 16, False), (0x7FFFFFFFFFFFFF00, 512, False), (ST, 1, True)], "outside memory")
    bad_chain("status-outside-ram", [(HDR, 16, False), (DATA, 512, False), (RAM, 1, True)], "outside memory")
    bad_chain("no-status-byte", [(HDR, 16, False)], "whole header and a status")
    bad_chain("short-header", [(HDR, 8, False), (ST, 1, True)], "whole header and a status")
    bad_chain("readable-after-writable", [(HDR, 16, False), (ST, 1, True), (DATA, 512, False)], "after a writable")
    broken("descriptor-loop", Prog().init().header(OUT, 0).descriptor(0, HDR, 16, NEXT, 1).descriptor(1, DATA, 512, NEXT, 0).submit([0]), "loop")
    broken("descriptor-points-at-itself", Prog().init().descriptor(0, HDR, 16, NEXT, 0).submit([0]), "loop")
    broken("next-outside-table", Prog().init().descriptor(0, HDR, 16, NEXT, 8).submit([0]), "outside the table")
    broken("head-outside-table", Prog().init().submit([200]), "outside the table")
    broken("indirect-descriptor", Prog().init().descriptor(0, HDR, 16, INDIRECT).submit([0]), "indirect")
    broken("available-index-jumps", Prog().init().w32(AVAIL, 100 << 16).reg(0x50, 0), "jumped by 100")
    for nm, num in (("queue-size-zero", 0), ("queue-size-not-power-of-two", 6), ("queue-size-too-big", 512)):
        broken(nm, Prog().init(num=8).reg(0x44, 0).reg(0x38, num).reg(0x44, 1), "bad queue size")
    broken("table-outside-ram", Prog().init(desc=RAM), "descriptor table")
    broken("table-misaligned", Prog().init(desc=DESC + 4), "descriptor table")
    broken("avail-ring-crosses-end", Prog().init(avail=RAM - 8), "available ring")
    broken("used-ring-above-4gib", Prog().init(used=(1 << 32) + USED), "used ring")
    broken("notify-before-driver-ok", Prog().init(ok=False).reg(0x50, 0), "before the driver")
    broken("notify-before-anything", Prog().reg(0x50, 0), "before the driver")
    broken("notify-after-reset", Prog().init().reg(0x70, 0).reg(0x50, 0), "before the driver")

    # every other address outside RAM still stops the run
    check("just-past-the-window", Prog().w32(0xd0001000, 1), status="bad_memory", detail="at %d" % 0xd0001000)
    check("other-memory-with-a-disk", Prog().w32(0x40000000, 1), status="bad_memory", detail="at %d" % 0x40000000)
    check("window-without-a-disk", Prog().read(0), status="bad_memory", detail="at %d" % 0xd0000000, no_disk=True)

    # which files may be a disk
    os.mkdir(tmp.name + "/dir")
    os.mkfifo(tmp.name + "/fifo")
    target = new_disk("target.img")
    os.symlink(target, tmp.name + "/link")
    refused_disk("directory-refused", tmp.name + "/dir", "open disk")
    refused_disk("directory-refused-read-only", tmp.name + "/dir", "not a regular file", "--disk-ro")
    refused_disk("fifo-refused", tmp.name + "/fifo", "not a regular file")
    refused_disk("character-device-refused", "/dev/null", "not a regular file")
    refused_disk("symlink-refused", tmp.name + "/link", "symbolic link")
    refused_disk("missing-refused", tmp.name + "/none", "No such file")
    if os.path.exists(tmp.name + "/none"):
        fail("missing-refused", "the file was created")
    refused_disk("odd-size-refused", tmpfile("odd", b"x" * 1000), "whole number of sectors")
    refused_disk("empty-refused", tmpfile("empty", b""), "whole number of sectors")
    # a second supervisor on a held image
    held = new_disk("held.img")
    holder = subprocess.Popen([b + "/spore", b + "/guests/disk/prog.img", "--report", tmp.name + "/holder.json", "--ram-mib", "64", "--initrd", tmpfile("hold", Prog().read(0).hang().blob()),
                               "--expect-file", tmpfile("e2", b"PASS\n"), "--timeout-ms", "4000", "--disk", held], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        if holder.stdout.readline().strip() != b"74726976":
            fail("lock", "the holder did not start")
        refused_disk("held-image-refused", held, "in use")
        refused_disk("held-image-refused-read-only", held, "in use", "--disk-ro")
    finally:
        holder.kill(); holder.wait()
    check("lock-released-after-exit", Prog().init().request(FLUSH, 0), [st(0)], disk=held)
    # two readers may share
    shared = new_disk("shared.img")
    with open(shared, "rb") as f:
        fcntl.flock(f, fcntl.LOCK_SH)
        check("readers-share", Prog().read(0), [h(0x74726976)], disk=shared, flag="--disk-ro")
        refused_disk("writer-refused-while-read", shared, "in use")
else:
    p = Prog().init().fill(DATA, 512, 3).request(OUT, 9, DATA).request(FLUSH, 0).request(IN, 9, DATA)
    path = new_disk()
    code, j, out = run("cycles", p, path, ["--repeat", "200"], cap=24)
    if code != 0 or j["runs"] != 200 or j["fd_growth"] or j["kvm_maps"] or j["thread_growth"] or j["lock_growth"] or j["vm_growth_kib"] >= 65536:
        fail("cycles", "exit %d" % code, j)
    want = bytearray(ORIGINAL); want[9 * 512:10 * 512] = pattern(512, 3)
    if open(path, "rb").read() != bytes(want):
        fail("cycles", "disk differs")
    count += 1
print("ok: %d cases" % count)
