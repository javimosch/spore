#!/usr/bin/env python3
"""TCP situations with a real Linux guest. usage: cases.py WORK BUILD CASE
endings   refused, connect timeout, unlisted port, unlisted address
many      64 connections at once, the 65th refused, then one after they end
churn     200 connections one after another
pressure  16 MiB waiting behind a server, and 16 MiB behind a guest, that stop
          reading; a third connection works meanwhile; memory stays bounded
reuse     70 connections one after another: more than the 64 slots
midreset  resets with data still moving, each way: neither side may see a clean
          end. The same properties are checked directly first (no VM)
silent    a guest that never receives: the connection ends at the retry limit"""
import os, socket, sys, tempfile, threading, time
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import run, nwork, ntest, dwork

IP = run.GUEST_VIEW

def boot(work, build, allow, commands, extra=[]):
    steps = nwork.UP + [nwork.ex("route", "ip route add 192.0.2.0/24 via 10.77.0.1 && echo ok", "ok")]
    for i, (command, want) in enumerate(commands):
        steps.append(nwork.ex("c%d" % i, command, want))
    args = []
    for entry in allow:
        args += ["--tcp-allow", entry]
    rep, _ = ntest.sup_run(work, build, steps, extra=args + extra, tag="case")
    return rep

def full_listener():
    """a listener whose backlog is full: further SYNs are dropped, as by a silent host"""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(0)
    first = socket.create_connection(s.getsockname(), timeout=2)
    return s, first

def endings(work, build, srv):
    idle = socket.socket()
    idle.bind(("127.0.0.1", 0))          # bound, not listening: refuses
    silent = full_listener()
    probe = socket.socket()
    probe.settimeout(1)
    try:
        probe.connect(silent[0].getsockname())
        sys.exit("FAIL the silent listener answers: the timeout case would prove nothing")
    except socket.timeout:
        pass
    probe.close()
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port), "%s:9001=127.0.0.1:%d" % (IP, idle.getsockname()[1]),
             "%s:9002=127.0.0.1:%d" % (IP, silent[0].getsockname()[1])]
    rep = boot(work, build, allow, [
        ("tcpc %s 9001 both:1:1" % IP, "connect=refused"),
        ("a=$(cut -d. -f1 /proc/uptime); tcpc %s 9002 both:1:1; b=$(cut -d. -f1 /proc/uptime); [ $((b-a)) -le 3 ] && echo quick" % IP, "connect=refused\nquick"),
        ("tcpc %s 9003 both:1:1" % IP, "connect=refused"),
        ("tcpc 192.0.2.9 9000 both:1:1", "connect=timeout"),
    ], extra=["--tcp-connect-ms", "1000"])
    if srv.records() or rep["tcp_connections"] != 0 or "other_destination:" not in rep["net_drops"]:
        sys.exit("FAIL something connected, or the unlisted address was not dropped: %r %r" % (srv.records(), rep))
    return "refused, timeout, unlisted port and unlisted address"

def many(work, build, srv):
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port)]
    rep = boot(work, build, allow, [
        ("for i in $(seq 1 64); do tcpc %s 9000 hold:10:0 > /tmp/h$i & done; sleep 4; echo started" % IP, "started"),
        ("tcpc %s 9000 both:7:7" % IP, "connect=refused"),
        ("wait; cat /tmp/h* | grep -c 'bad=0 end=eof'", "64"),
        ("sleep 2; tcpc %s 9000 both:7:7 | grep -c 'bad=0 end=eof'" % IP, "1"),
    ])
    time.sleep(0.3)
    held = [r for r in srv.records() if r["plan"] == "hold:10:0" and r["got"] == 10 and r["end"] == "eof"]
    if len(held) != 64 or rep["tcp_connections"] != 65 or rep["tcp_resets"] != 0:
        sys.exit("FAIL %d held connections complete at the server; %r" % (len(held), rep))
    return "64 at once, the 65th refused, another after"

def memory_of(build):
    """(resident KiB, address space KiB, threads) of the running supervisor"""
    exe = os.path.realpath(build + "/spore")
    for pid in os.listdir("/proc"):
        try:
            if pid.isdigit() and os.path.realpath("/proc/%s/exe" % pid) == exe:
                st = dict(l.split(":", 1) for l in open("/proc/%s/status" % pid).read().splitlines())
                return int(st["VmRSS"].split()[0]), int(st["VmSize"].split()[0]), int(st["Threads"])
        except (OSError, KeyError):
            pass
    return None

class Sampler:
    """samples the supervisor whenever the server has finished another batch"""
    def __init__(self, build, srv, marks):
        self.seen, self.stop = {}, False
        def watch():
            while not self.stop:
                n = len(srv.records())
                for m in marks:
                    if n >= m and m not in self.seen:
                        self.seen[m] = memory_of(build)
                time.sleep(0.02)
        self.t = threading.Thread(target=watch, daemon=True)
        self.t.start()

def churn(work, build, srv):
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port)]
    sampler = Sampler(build, srv, [50, 100, 150, 200])
    rep = boot(work, build, allow, [
        ("n=0; for i in $(seq 1 200); do tcpc %s 9000 both:100:100 | grep -q 'bad=0 end=eof' && n=$((n+1)); done; echo $n" % IP, "200"),
        ("sleep 2; echo settled", "settled"),
    ])
    time.sleep(0.3)
    sampler.stop = True
    # in this plan the server reads exactly 100 bytes and then closes
    done = [r for r in srv.records() if r["got"] == 100 and r["sent"] == 100 and not r["send_error"]]
    at = sampler.seen
    if len(at) != 4 or None in at.values():
        sys.exit("FAIL memory was not sampled: %r" % at)
    # resident memory must be flat once warm; stated bound: 8 MiB from 100 to 200
    if at[200][0] - at[100][0] > 8192 or at[200][2] > at[100][2] + 4:
        sys.exit("FAIL growth: (resident KiB, address KiB, threads) %r" % at)
    if len(done) != 200 or rep["tcp_connections"] != 200 or rep["tcp_resets"] or rep["fd_growth"] or rep["thread_growth"] > 0:
        sys.exit("FAIL %d complete; %r" % (len(done), rep))
    return "200 of 200; (resident KiB, address space KiB, threads) at 50/100/150/200: %r" % [at[m] for m in sorted(at)]

# stated before the first run: resident memory while stalled may exceed what it
# was after one small connection by at most this
BOUND_KIB = 8192

def pressure(work, build, srv):
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port)]
    samples, stop = [], []
    def watch():
        while not stop:
            m = memory_of(build)
            if m:
                samples.append((len(srv.records()), m[0]))
            time.sleep(0.05)
    t = threading.Thread(target=watch, daemon=True)
    t.start()
    rep = boot(work, build, allow, [
        ("tcpc %s 9000 both:100:100 | grep -c 'bad=0 end=eof'; sleep 1" % IP, "1"),
        ("tcpc %s 9000 server-stall:16777216:100 > /tmp/a & tcpc %s 9000 guest-stall:100:16777216 > /tmp/b & sleep 1; echo stalled" % (IP, IP), "stalled"),
        ("tcpc %s 9000 both:5000:5000 | grep -c 'bad=0 end=eof'; [ -s /tmp/a ] || [ -s /tmp/b ] || echo meanwhile" % IP, "1\nmeanwhile"),
        ("wait; grep -c 'sent=16777216:.*got=100:.*bad=0 end=eof' /tmp/a; grep -c 'sent=100:.*got=16777216:.*bad=0 end=eof' /tmp/b", "1\n1"),
    ])
    stop.append(1)
    t.join()
    # after the first connection, before either big one has finished
    base = [r for n, r in samples if n == 1]
    stalled = [r for n, r in samples if n == 2]
    if len(base) < 5 or len(stalled) < 10:
        sys.exit("FAIL memory was not sampled enough: %d and %d samples" % (len(base), len(stalled)))
    grew = max(stalled) - max(base)
    if grew > BOUND_KIB or rep["tcp_resets"]:
        sys.exit("FAIL grew %d KiB (bound %d); %r" % (grew, BOUND_KIB, rep))
    return "both 16 MiB arrived, a third connection worked meanwhile; resident memory +%d KiB (bound %d)" % (grew, BOUND_KIB)

def reuse(work, build, srv):
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port)]
    # stops at the first connection that fails, so a stuck slot is reported fast
    rep = boot(work, build, allow, [
        ("n=0; for i in $(seq 1 70); do tcpc %s 9000 both:10:10 | grep -q 'bad=0 end=eof' || break; n=$((n+1)); done; echo $n" % IP, "70"),
    ])
    if rep["tcp_connections"] != 70:
        sys.exit("FAIL reuse: %r" % rep)
    return "70 connections through 64 slots"

MID = 64 * 1048576

def mid_check(outputs, records, where):
    """what must hold however much got through before the reset"""
    import re
    guest_side = re.fullmatch(r"sent=\d+:\w+ got=(\d+):\w+ bad=0 end=reset( send=\w+)?", outputs[0])
    if not guest_side or int(guest_side.group(1)) >= MID // 2:
        sys.exit("FAIL midreset %s: server reset seen as %r" % (where, outputs[0]))
    ended = [r for r in records if r["plan"] == "guest-abort:%d:0" % MID]
    wrote = re.fullmatch(r"aborted sent=(\d+)", outputs[1])
    if not wrote or not 0 < int(wrote.group(1)) < MID:
        sys.exit("FAIL midreset %s: the client did not abort with its buffers full: %r" % (where, outputs[1]))
    # less arrived than was written: data was waiting when the reset came
    if len(ended) != 1 or ended[0]["end"] != "ConnectionResetError" or ended[0]["got"] >= int(wrote.group(1)):
        sys.exit("FAIL midreset %s: guest reset seen by the server as %r" % (where, ended))
    return int(guest_side.group(1)), ended[0]["got"], int(wrote.group(1))

def midreset(work, build, srv):
    plans = ["server-abort:0:%d" % MID, "guest-abort:%d:0" % MID]
    direct = [run.reference(work + "/tcpc", srv.port, p) for p in plans]
    time.sleep(0.5)
    time.sleep(2.5)
    mid_check(direct, srv.records(), "directly")
    before = len(srv.records())
    outputs = []
    steps = nwork.UP + [nwork.ex("route", "ip route add 192.0.2.0/24 via 10.77.0.1 && echo ok", "ok")]
    for i, p in enumerate(plans):
        steps.append(("m%d" % i, "tcpc %s 9000 %s" % (IP, p), lambda got: None))
    steps.append(nwork.ex("settle", "sleep 4; echo ok", "ok"))
    rep, answers = ntest.sup_run(work, build, steps, extra=["--tcp-allow", "%s:9000=127.0.0.1:%d" % (IP, srv.port)], tag="mid")
    time.sleep(2.5)
    got, reached, wrote = mid_check([answers["m0"], answers["m1"]], srv.records()[before:], "through spore")
    return "guest saw reset after %d of %d bytes; server saw reset after %d of %d the guest had written" % (got, MID // 2, reached, wrote)

def silent(work, build, srv):
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port)]
    # every data segment toward the guest is lost: spore must give up with a reset
    rep = boot(work, build, allow, [
        ("tcpc %s 9000 reply:5:5000" % IP, "sent=5:%s got=0:14650fb0739d0383 bad=0 end=reset" % fnv(5)),
    ], extra=["--tcp-lose", "h:data:1000000"])
    if rep["tcp_lost_frames"] < 8 or rep["tcp_resets"] != 1:
        sys.exit("FAIL %r" % rep)
    return "gave up after %d lost segments, reset on both sides" % rep["tcp_lost_frames"]

def fnv(n):
    h = 1469598103934665603
    for i in range(n):
        h = ((h ^ ((i * 31 + (i >> 8) * 7 + (i >> 16) + 1) & 255)) * 1099511628211) & 0xffffffffffffffff
    return "%016x" % h

if __name__ == "__main__":
    work, build, name = sys.argv[1:4]
    with tempfile.TemporaryDirectory() as d:
        server = run.Server(d)
        try:
            print("ok %s: %s" % (name, {"endings": endings, "many": many, "churn": churn, "midreset": midreset, "reuse": reuse, "pressure": pressure, "silent": silent}[name](work, build, server)))
        except dwork.Failed as e:
            sys.exit("FAIL %s: %s" % (name, str(e)[-1500:]))
        finally:
            server.stop()
