#!/usr/bin/env python3
"""Long-running guests. usage: run.py WORK BUILD CASE [ARG]
WORK holds serial/, disk/ and tcp/ (see tests/README.md). One case, under 28 s;
`soak` alone takes 12 minutes."""
import ctypes, hashlib, json, os, random, select, signal, subprocess, sys, tempfile, threading, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from guest import Guest, fail
import run as tcprun, dwork, hostdisk, dtest

# the memory bound, fixed before the first measurement of a fix
GROW_KIB, SECOND_HALF_KIB = 8192, 1024
WARM = 5

def warm(g):
    time.sleep(max(0, WARM - (time.time() - g.started)))
    return g.memory()

def bounded(name, a, b, c):
    if c - a > GROW_KIB or c - b > SECOND_HALF_KIB:
        fail("%s: memory outside guest RAM, KiB: %d -> %d -> %d" % (name, a, b, c))
    return "memory outside guest RAM %d -> %d -> %d KiB" % (a, b, c)

def stopped(g, secs=8):
    code, rep, took = g.end(secs)
    if code != 106 or rep["status"] != "stopped" or not rep["stop_requested"]:
        fail("not a stop: exit %d %r" % (code, rep))
    return rep, took

def polite(g, secs=8):
    code, rep, took = g.end(secs)
    if code != 0 or rep["status"] != "ok" or not rep["stop_requested"]:
        fail("not a polite stop: exit %d %r" % (code, rep))
    return rep, took

POLITE = ["--stop-send", "reboot -f"]
IGNORE = ["--stop-send", "true", "--stop-grace-ms", "2000"]

# ---- rule 1 -----------------------------------------------------------------
def limits(work, build, arg):
    base = [build + "/spore", work + "/serial/vmlinuz", "--report", "/tmp/limits.json"]
    bad = [["--timeout-ms", "0"], ["--timeout-ms", "600001"], ["--timeout-ms", "None"], ["--max-output", "0"], ["--max-output", "67108865"],
           ["--ram-mib", "none"], ["--repeat", "none"], ["--stop-grace-ms", "none", "--stop-send", "x"], ["--stop-grace-ms", "0", "--stop-send", "x"],
           ["--stop-grace-ms", "600001", "--stop-send", "x"], ["--stop-grace-ms", "5"], ["--stop-send", ""], ["--stop-send", "x" * 4097],
           ["--net", "on", "--isolate", "off", "--dns", "9.9.9.9", "--dns-max", "none"], ["--net", "on", "--isolate", "off", "--tcp-allow", "192.0.2.1:1=127.0.0.1:1", "--tcp-connect-ms", "none"]]
    for flags in bad:
        r = subprocess.run(base + flags, capture_output=True, stdin=subprocess.DEVNULL, timeout=5)
        if r.returncode != 80:
            fail("%r: exit %d, want 80: %r" % (flags[:3], r.returncode, r.stderr[-200:]))
        # refused for this value, not for some other rule (such as --isolate)
        name = flags[-2] if flags[0] == "--net" else flags[0]
        if ('"message":"' + name).encode() not in r.stderr:
            fail("%r: refused, but not for %s: %r" % (flags[:3], name, r.stderr[-200:]))
    for kw, code in (({"timeout": "300"}, 105), ({"output": "100"}, 96)):
        g = Guest(work, build, ready=False, **kw)
        got = g.end(10)[0]
        if got != code:
            fail("%r: exit %d, want %d" % (kw, got, code))
    g = Guest(work, build)
    g.send("reboot -f\n")
    code, rep, _ = g.end()
    if code != 0 or rep["stop_requested"] or rep["output_undelivered"] or not 100 < rep["ran_ms"] < 20000:
        fail("plain run: %d %r" % (code, rep))
    print("ok limits: %d bad values refused; numbers still limit; none runs and reports" % len(bad))

# ---- rule 3 -----------------------------------------------------------------
def console(work, build, arg):
    g = Guest(work, build)
    g.cmd("x=$(printf '%01016d' 0)")
    a = warm(g)
    seen, want, mid = hashlib.sha256(), hashlib.sha256(), None
    for half in (0, 1):
        got = g.until(g.start("i=%d; while [ $i -lt %d ]; do echo \"$((100000+i)) $x\"; i=$((i+1)); done" % (half * 1536, half * 1536 + 1536)), 16)
        seen.update(got)
        want.update(b"".join(b"%d %s\n" % (100000 + i, b"0" * 1016) for i in range(half * 1536, half * 1536 + 1536)))
        if half == 0:
            mid = g.memory()
            first = len(got)
    c = g.memory()
    if seen.hexdigest() != want.hexdigest():
        fail("console: output differs (%d bytes in the first half)" % first)
    print("ok console: %d bytes of output, equal hash; %s" % (2 * first, bounded("console", a, mid, c)))
    g.close()

def writes(work, build, arg):
    g = Guest(work, build)
    a = warm(g)
    for k in range(20000):
        if k == 10000:
            mid = g.memory()
        g.send("echo k%d\n" % k)
        g.until(b"k%d\n" % k, 5)
    print("ok writes: 20000 separate writes answered; %s" % bounded("writes", a, mid, g.memory()))
    g.close()

def idle(work, build, arg):
    g = Guest(work, build)
    a = warm(g)
    def cpu():
        f = open("/proc/%d/stat" % g.server()).read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
    before = cpu()
    time.sleep(10)
    mid = g.memory()
    time.sleep(10)
    used = cpu() - before
    c = g.memory()
    if used > 0.6:
        fail("idle: %.2f s of CPU in 20 s, bound 0.60" % used)
    print("ok idle: %.2f s of CPU in 20 s (%.1f %% of a core); %s" % (used, used * 5, bounded("idle", a, mid, c)))
    g.close()

Server = tcprun.Server

IP = tcprun.GUEST_VIEW

def tcp_flags(srv):
    return ["--tcp-allow", "%s:9000=127.0.0.1:%d" % (IP, srv.port)]

def lookups(work, build, arg):
    import importlib.util
    # the offline network namespace of tests/dns/net.py, entered by this script
    if os.environ.get("SPORE_BLOCKNET") != "1":
        os.environ["SPORE_BLOCKNET"] = "1"
        os.execvp("unshare", ["unshare", "-n", sys.executable, "-B", os.path.abspath(__file__)] + sys.argv[1:])
    spec = importlib.util.spec_from_file_location("dnsnet", os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "dns", "net.py"))
    dns = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(dns)
    d = tempfile.mkdtemp()
    x = dns.Dns(d)
    try:
        g = Guest(work, build, "net", dns.spore_dns() + ["--dns-max", "100000", "--net-public", "on"], wrap=dns.jail(x))
        loop = "n=0; i=0; while [ $i -lt 125 ]; do j=0; while [ $j -lt 20 ]; do busybox nslookup -type=a plain.test 10.77.0.1 >/tmp/n$j 2>&1 & j=$((j+1)); done; wait; n=$((n+$(cat /tmp/n* | grep -c %s))); i=$((i+1)); done; echo $n" % dns.WEB
        a = warm(g)
        one = g.cmd(loop, 12)
        mid = g.memory()
        two = g.cmd(loop, 12)
        time.sleep(0.5)
        c = g.memory()
        g.signal()
        rep, _ = stopped(g)
        asked = dict(p.split(":") for p in rep["dns"].split())
        if int(asked["answered"]) < 5000:
            fail("lookups: %r %r %r" % (one, two, asked))
        print("ok lookups: %s answered (guest counted %s + %s); %s" % (asked["answered"], one, two, bounded("lookups", a, mid, c)))
    finally:
        x.net.stop()

def flushes(work, build, arg):
    """many disk requests: each write is followed by a sync"""
    image = work + "/flushes.img"
    hostdisk.make(image)
    g = Guest(work, build, "disk", ["--disk", image])
    g.cmd("mount -t ext4 /dev/vda /mnt")
    loop = "i=0; while [ $i -lt 700 ]; do echo $i > /mnt/f$((i%16)) && sync; i=$((i+1)); done; echo $i"
    a = warm(g)
    one = g.cmd(loop, 9)
    mid = g.memory()
    two = g.cmd(loop, 9)
    c = g.memory()
    if (one, two) != ("700", "700"):
        fail("flushes: %r %r" % (one, two))
    print("ok flushes: 1400 writes, each synced; %s" % bounded("flushes", a, mid, c))
    g.close()
    os.remove(image)

# ---- rule 5 -----------------------------------------------------------------
# A Linux guest takes a burst as fast as the port offers it (there is no line
# speed), and its programs wait until the burst is in: about 20 s per MiB.
def input_(work, build, arg):
    g = Guest(work, build)
    n = 10922 * 96                                   # 1 MiB in whole lines
    data = (bytes(range(32, 127)) + b"\n") * (n // 96)
    a = g.memory()
    mark = g.start("sleep 5; head -c %d | sha256sum" % n)
    t = threading.Thread(target=g.send, args=(data,), daemon=True)
    t.start()
    got = g.until(mark, 24).decode()
    c = g.memory()
    if hashlib.sha256(data).hexdigest() not in got:
        fail("input: guest got something else: %r" % got)
    if c - a > GROW_KIB:
        fail("input: memory %d -> %d KiB" % (a, c))
    print("ok input: 1 MiB to a guest whose program waited, equal hash; memory %d -> %d KiB" % (a, c))
    g.close()

def held(work, build, arg):
    """a guest that never reads its port: spore must stop taking input"""
    p = subprocess.Popen([build + "/spore", build + "/guests/serial/hang.img", "--ram-mib", "300", "--timeout-ms", "9000", "--report", "/tmp/held.json"],
                         stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    accepted = [0]
    def writer():
        try:
            for _ in range(4096):
                accepted[0] += os.write(p.stdin.fileno(), b"#" * 4096)
        except OSError:
            pass
    try:
        time.sleep(0.5)
        from guest import memory
        a = memory(p.pid)
        threading.Thread(target=writer, daemon=True).start()
        time.sleep(3)
        b, first = memory(p.pid), accepted[0]
        time.sleep(3)
        c = memory(p.pid)
        if accepted[0] > 2 << 20 or accepted[0] != first:
            fail("held: %d then %d bytes of 16 MiB taken from a guest that reads nothing" % (first, accepted[0]))
        if c - a > GROW_KIB or c - b > SECOND_HALF_KIB:
            fail("held: memory %d -> %d -> %d KiB" % (a, b, c))
        p.send_signal(signal.SIGTERM)
        if p.wait(3) != 106:
            fail("held: exit %d" % p.returncode)
        print("ok held: only %d bytes of 16 MiB taken from a guest that reads nothing; memory %d -> %d -> %d KiB; stop works" % (accepted[0], a, b, c))
    finally:
        if p.poll() is None:
            p.kill()

# ---- rule 6 -----------------------------------------------------------------
FLOOD = "x=$(printf '%%01000d' 0); i=0; while [ $i -lt %d ]; do echo $x; i=$((i+1)); done"

def stalled(work, build, arg):
    g = Guest(work, build, flags=IGNORE)
    a = g.memory()
    g.send(FLOOD % 100000 + "\n")
    time.sleep(5)
    b = g.memory()
    time.sleep(5)
    c = g.memory()
    if g.p.poll() is not None:
        fail("stalled: spore ended by itself")
    g.signal()
    code, rep, took = g.end(6, read=False)
    if code != 106 or not 1.9 < took < 5.0 or rep["output_undelivered"] < 1 or rep["output_undelivered"] > 80000 + 65536:
        fail("stalled: exit %d after %.1f s %r" % (code, took, rep))
    print("ok stalled: stdout unread 10 s; SIGTERM ended it after %.1f s (grace 2 s), %d bytes reported undelivered; %s" % (took, rep["output_undelivered"], bounded("stalled", a, b, c)))

def resumed(work, build, arg):
    g = Guest(work, build)
    g.send(FLOOD % 400 + "; reboot -f\n")
    time.sleep(8)
    if g.p.poll() is not None:
        fail("resumed: spore ended while nobody read")
    code, rep, _ = g.end(15)
    whole = (b"0" * 1000 + b"\n") * 400
    if code != 0 or whole not in bytes(g.buf) or rep["output_undelivered"]:
        fail("resumed: exit %d, %d bytes, %r" % (code, len(g.buf), rep))
    print("ok resumed: 400 KB held for 8 s, then all delivered, exit 0")

def drained(work, build, arg):
    """the guest ends while nobody reads: a deadline gives up on the rest"""
    g = Guest(work, build, timeout="6000")
    g.send(FLOOD % 130 + "; reboot -f\n")
    code, rep, took = g.end(12, read=False)
    if rep["output_undelivered"] < 1 or not 4 < took < 11:
        fail("drained: %d after %.1f s %r" % (code, took, rep))
    print("ok drained: guest done, stdout never read: ended after %.1f s as %s, %d bytes undelivered" % (took, rep["status"], rep["output_undelivered"]))

# ---- rule 7 -----------------------------------------------------------------
def stop(work, build, arg):
    sig = getattr(signal, "SIG" + arg)
    g = Guest(work, build, flags=POLITE)
    g.signal(sig)
    _, took_a = polite(g)
    g = Guest(work, build, flags=IGNORE)
    g.signal(sig)
    _, took_b = stopped(g)
    if not 1.9 < took_b < 4:
        fail("ignored stop text: ended after %.2f s" % took_b)
    g = Guest(work, build)
    g.signal(sig)
    _, took_c = stopped(g)
    if took_c > 2:
        fail("no --stop-send: ended after %.2f s" % took_c)
    print("ok stop %s: polite exit 0 (%.2f s); text ignored: 106 after %.2f s; no text: 106 after %.2f s" % (arg, took_a, took_b, took_c))

def stop_more(work, build, arg):
    g = Guest(work, build, flags=["--stop-send", "true", "--stop-grace-ms", "60000"])
    g.signal()
    time.sleep(0.5)
    if g.p.poll() is not None:
        fail("ended during the grace")
    g.signal(signal.SIGINT)
    rep, took = stopped(g, 3)
    if "second" not in rep["detail"] or took > 2:
        fail("second signal: %.2f s %r" % (took, rep))
    for delay in (0.05, 0.4):
        g = Guest(work, build, ready=False)
        time.sleep(delay)
        g.signal()
        stopped(g, 3)
    g = Guest(work, build, flags=["--stop-send", "true", "--stop-grace-ms", "8000"], timeout="4000")
    g.signal()
    code, rep, _ = g.end(6)
    if code != 105 or not rep["stop_requested"]:
        fail("deadline first: %d %r" % (code, rep))
    g = Guest(work, build, flags=["--stop-send", "true", "--stop-grace-ms", "300"], timeout="8000")
    g.signal()
    stopped(g, 3)
    print("ok stop-more: second signal %.2f s; stop during boot; deadline and grace, whichever is first" % took)

def stop_other(work, build, arg):
    g = Guest(work, build, flags=["--stop-send", "echo go\"\"ne"])
    g.signal()
    g.until(b"gone", 3)
    g.signal()
    stopped(g, 3)
    # SIGHUP that the caller ignores, as under nohup, stays ignored
    g = Guest(work, build, preexec=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))
    g.signal(signal.SIGHUP)
    time.sleep(0.5)
    if g.cmd("echo alive") != "alive":
        fail("an ignored SIGHUP ended the run")
    g.signal()
    stopped(g)
    g = Guest(work, build, flags=["--repeat", "5"] + POLITE)
    g.signal()
    code, rep, _ = g.end(8)
    if code != 0 or rep["runs"] != 1:
        fail("repeat: %d %r" % (code, rep))
    g = Guest(work, build, flags=["--repeat", "5"])
    g.send("reboot -f\n")
    g.until(b"READY\n", 8)
    g.signal()
    rep, _ = stopped(g)
    if rep["runs"] != 2:
        fail("repeat stopped in run 2: %r" % rep)
    print("ok stop-other: stop text reaches the guest; an ignored SIGHUP stays ignored; a stop ends --repeat")

# ---- rule 8 -----------------------------------------------------------------
def disk(work, build, arg):
    image = work + "/stop.img"
    hostdisk.make(image)
    keep = {("acked/f%d" % i): dwork.lines(1024 + i) for i in range(20)}
    g = Guest(work, build, "disk", ["--disk", image])
    g.cmd("mount -t ext4 /dev/vda /mnt && mkdir /mnt/acked && i=0; while [ $i -lt 20 ]; do awk -v n=$((1024+i)) 'BEGIN{for(i=0;i<n;i++)printf \"%063d\\n\",i}' > /mnt/acked/f$i; i=$((i+1)); done; sync")
    g.send("i=0; while :; do dd if=/dev/urandom of=/mnt/junk$((i%8)) bs=64k count=16 2>/dev/null; echo W$i; sync; i=$((i+1)); done\n")
    g.until(b"W1\n")
    time.sleep(float(arg or "0.3"))
    g.signal()
    rep, _ = stopped(g)
    code, out = hostdisk.fsck(image)
    if code != 0:
        fail("e2fsck: %s" % out[-500:])
    got = hostdisk.files(image)
    for n, data in keep.items():
        if got.get(n) != data:
            fail("flushed file %s lost or damaged" % n)
    # the lock is free: the same image boots again at once
    g = Guest(work, build, "disk", ["--disk", image] + POLITE)
    g.signal()
    polite(g)
    os.remove(image)
    print("ok disk: stopped while writing (%d disk writes); flushed files intact, e2fsck clean, lock free" % rep["disk_writes"])

def transfer(work, build, arg):
    M = 16 * 1048576
    # the reading side waits 3 s, so the transfer is certainly unfinished at 1 s
    plan = "server-stall:%d:100" % M if arg == "up" else "guest-stall:100:%d" % M
    d = tempfile.mkdtemp()
    srv = Server(d)
    try:
        g = Guest(work, build, "net", tcp_flags(srv))
        g.send("tcpc %s 9000 %s\n" % (IP, plan))
        time.sleep(1)
        g.signal()
        rep, _ = stopped(g)
        time.sleep(3.5)
        r = srv.records()
        if len(r) != 1:
            fail("transfer %s: server records %r" % (arg, r))
        r = r[0]
        moved = r["got"] if arg == "up" else r["sent"]
        error = r["end"] if arg == "up" else r["send_error"]
        clean = error in ("eof", "none", "")
        if moved >= M:
            fail("transfer %s finished before the stop: nothing shown: %r" % (arg, r))
        if clean:
            fail("transfer %s: the server saw a clean end after %d of %d bytes: %r" % (arg, moved, M, r))
        print("ok transfer %s: stopped mid-transfer, %d of %d bytes; server saw %s" % (arg, moved, M, error))
    finally:
        srv.stop()

def pending(work, build, arg):
    d = tempfile.mkdtemp()
    srv = Server(d)
    try:
        # nothing answers at the resolver's address: lookups stay waiting
        g = Guest(work, build, "net", tcp_flags(srv) + ["--dns", "127.0.0.9", "--dns-name", "a.test"])
        g.cmd("for i in $(seq 1 64); do tcpc %s 9000 hold:10:0 >/dev/null & done; sleep 3" % IP)
        g.send("for i in $(seq 1 12); do busybox nslookup -type=a a.test 10.77.0.1 >/dev/null 2>&1 & done\n")
        time.sleep(0.7)
        g.signal()
        rep, took = stopped(g)
        asked = dict(p.split(":") for p in rep["dns"].split())
        if rep["tcp_connections"] != 64 or int(asked["sent"]) < 1 or int(asked["answered"]) != 0:
            fail("pending: %r" % rep)
        print("ok pending: stopped with 64 connections open and %s lookups waiting, in %.2f s" % (asked["sent"], took))
    finally:
        srv.stop()

# ---- rules 9 and 10 ---------------------------------------------------------
def random_(work, build, arg):
    rng = random.Random(int(arg))
    seen = {}
    for _ in range(10):
        flags = [[], POLITE, ["--stop-send", "true", "--stop-grace-ms", "100"]][rng.randrange(3)]
        g = Guest(work, build, flags=flags, ready=False)
        delay = rng.uniform(0.03, 1.3)
        end = time.time() + delay
        while time.time() < end:
            g.pump(end - time.time())
        g.signal(rng.choice([signal.SIGTERM, signal.SIGINT, signal.SIGHUP]))
        if flags == POLITE:
            # text typed before the shell is ready may be lost: a second signal then
            t = time.time()
            while g.p.poll() is None and time.time() - t < 1.5:
                g.pump(0.05)
            if g.p.poll() is None:
                g.signal()
        code, rep, _ = g.end(4)
        if code not in (0, 106) or not rep["stop_requested"]:
            fail("random after %.2f s %r: exit %d %r" % (delay, flags, code, rep))
        seen[code] = seen.get(code, 0) + 1
    left = [p for p in os.listdir("/proc") if p.isdigit() and os.path.exists("/proc/%s/exe" % p) and os.path.realpath("/proc/%s/exe" % p) == build + "/spore"]
    if left or "FLOCK" in "".join(l for l in open("/proc/locks") if any(" %s " % p in l for p in left)):
        fail("random: spore processes left: %r" % left)
    print("ok random %s: 10 stops at random moments, every one a report: %r; no process left" % (arg, seen))

def tgkill(pid, tid, sig):
    if ctypes.CDLL(None, use_errno=True).syscall(234, pid, tid, sig) != 0:
        fail("tgkill: errno %d" % ctypes.get_errno())

def threads(work, build, arg):
    """SIGTERM aimed at the k-th thread in turn, in the middle of a transfer , then the queued stop text ends the guest"""
    d = tempfile.mkdtemp()
    srv = Server(d)
    M = 16 * 1048576
    plan = "both:%d:%d" % (M, M)
    try:
        want = tcprun.reference(work + "/tcp/tcpc", srv.port, plan)
        total, done, k = 99, [], int(arg)       # total: known after the first start
        while k < total and len(done) < 2:
            g = Guest(work, build, "net", tcp_flags(srv) + POLITE + ["--stop-grace-ms", "15000"])
            mark = g.start("tcpc %s 9000 %s" % (IP, plan))
            time.sleep(0.3)
            pid = g.server()
            # spore's own threads: KVM puts a kernel worker in the process
            # (kvm-nx-lpage-recovery, PF_USER_WORKER 0x4000) that blocks every
            # signal, so a signal aimed at it never reaches spore
            tids = sorted(t for t in map(int, os.listdir("/proc/%d/task" % pid))
                          if not int(open("/proc/%d/task/%d/stat" % (pid, t)).read().rsplit(")", 1)[1].split()[6]) & 0x4000)
            total = len(tids)
            if k >= total:
                g.close()
                break
            tgkill(g.server(), tids[k], signal.SIGTERM)
            got = g.until(mark, 8).decode().strip()
            polite(g)
            if got != want:
                fail("thread %d of %d: transfer gave %r, directly %r" % (k, total, got, want))
            done.append(k)
            k += 1
        if not done:
            fail("threads: nothing was signalled: from %s of %d threads" % (arg, total))
        print("ok threads: SIGTERM at thread(s) %r of %d during a 16 MiB transfer each way: result as direct, polite exit 0" % (done, total))
    finally:
        srv.stop()

# ---- rule 2, and the 2000 connections of rule 3 ------------------------------
SOAK_SECONDS = int(os.environ.get("SOAK_SECONDS", "660"))
SOAK_HALF = int(os.environ.get("SOAK_HALF", "1000"))   # connections, in each of two halves

def soak(work, build, arg):
    """one guest for over 11 minutes: each second a disk write, a TCP request and
    a console line; then 2000 connections; then a polite stop"""
    d = tempfile.mkdtemp()
    srv = Server(d)
    image = work + "/soak.img"
    hostdisk.make(image)
    try:
        g = Guest(work, build, "both", tcp_flags(srv) + ["--disk", image] + POLITE)
        g.cmd("mount -t ext4 /dev/vda /mnt && mkdir -p /mnt/soak")
        g.send("i=0; while read -t 1 x; [ \"$x\" != end ]; do a=$(tcpc %s 9000 both:100:100 | grep -c 'bad=0 end=eof'); echo $i > /mnt/soak/f$((i%%16)) && sync; echo \"S $i $a $?\"; i=$((i+1)); done; echo LOOPEND\n" % IP)
        a = warm(g)
        start, n, samples, next_print = time.time(), 0, [], 0
        while time.time() - start < SOAK_SECONDS:
            line = g.until(b"\n", 6).decode()
            f = line.split()
            if len(f) != 4 or f[0] != "S" or int(f[1]) != n or f[2:] != ["1", "0"]:
                fail("soak after %.0f s: line %r, expected S %d 1 0" % (time.time() - start, line, n))
            n += 1
            if time.time() - start >= next_print:
                samples.append(g.memory())
                print("%4.0f s: %d rounds, %d KiB outside guest RAM" % (time.time() - start, n, samples[-1]), flush=True)
                next_print += 30
        g.send("end\n")
        g.until(b"LOOPEND\n", 8)
        c = g.memory()
        half = samples[len(samples) // 2]
        print(bounded("soak", a, half, c), flush=True)
        a = g.memory()
        count = "tcpc %s 9000 both:100:100 %d | grep -c 'bad=0 end=eof'" % (IP, SOAK_HALF)
        one = g.cmd(count, 40)
        mid = g.memory()
        two = g.cmd(count, 40)
        time.sleep(1)
        c = g.memory()
        if (one, two) != (str(SOAK_HALF),) * 2:
            fail("connections: %r %r" % (one, two))
        print("%d of %d connections; %s" % (2 * SOAK_HALF, 2 * SOAK_HALF, bounded("connections", a, mid, c)), flush=True)
        g.cmd("umount /mnt")
        g.signal()
        rep, _ = polite(g)
        code, out = hostdisk.fsck(image)
        got = hostdisk.files(image)
        last = {"soak/f%d" % (i % 16): b"%d\n" % i for i in range(n)}
        if code != 0 or any(got.get(k) != v for k, v in last.items()):
            fail("soak: disk: %d %s" % (code, out[-300:]))
        if rep["ran_ms"] < SOAK_SECONDS * 1000 or rep["tcp_connections"] != n + 2 * SOAK_HALF or rep["fd_growth"] or rep["thread_growth"] > 0:
            fail("soak: report %r" % rep)
        print("ok soak: %.1f minutes, %d rounds without a failure, polite stop exit 0; %d disk writes, %d connections, %d console bytes; disk clean" % (rep["ran_ms"] / 60000, n, rep["disk_writes"], rep["tcp_connections"], rep["output_bytes"]))
    finally:
        srv.stop()

CASES = {"limits": limits, "console": console, "flushes": flushes, "writes": writes, "idle": idle, "lookups": lookups, "input": input_, "held": held,
         "stalled": stalled, "resumed": resumed, "drained": drained, "stop": stop, "stop-more": stop_more, "stop-other": stop_other, "disk": disk,
         "transfer": transfer, "pending": pending, "soak": soak, "random": random_, "threads": threads}

def main():
    work, build, case = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]
    CASES[case](work, build, sys.argv[4] if len(sys.argv) > 4 else "")

main()
