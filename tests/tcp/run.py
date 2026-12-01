#!/usr/bin/env python3
"""TCP with a real Linux guest. usage: run.py WORK BUILD PLAN|SET [PLAN...]
       run.py gate WORK SET     the plans directly, no VM, twice: same results
WORK is the net work directory with netprobe replaced by tcpc (see prepare.sh).
Each PLAN runs in the guest against server.py; one boot for all of them."""
import json, os, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(here), "linux"))
sys.path.insert(1, os.path.dirname(here))
import nwork, ntest, dwork

GUEST_VIEW = "192.0.2.1"

M16 = 16 * 1048576
SETS = {
    # every size in both directions, both directions at once
    "sizes": ["both:0:0", "both:1:1", "both:1459:1459", "both:1460:1460", "both:1461:1461", "both:65536:65536", "reply:1000:1000"],
    "mib": ["both:1048576:1048576"],
    "up16": ["reply:%d:0" % M16],
    "down16": ["reply:0:%d" % M16],
    "both16": ["both:%d:%d" % (M16, M16)],
    # who closes first, and a half-close each way with data still going the other way
    "closes": ["server-first:3000000:100", "guest-first:70000:1000", "guest-half:0:300000"],
    "resets": ["server-reset:0:50000", "guest-reset:50000:0"],
    "stalls": ["server-stall:1000000:100", "guest-stall:100:1000000"],
    "short": ["both:20000:20000", "server-reset:0:3000", "guest-half:0:20000"],
}

def reference(tcpc, port, plan):
    return subprocess.run([tcpc, "127.0.0.1", str(port), plan], capture_output=True, text=True, timeout=22).stdout.strip()

class Server:
    def __init__(self, d):
        self.log = d + "/server.log"
        self.p = subprocess.Popen([sys.executable, "-I", "-B", here + "/server.py", self.log], stdout=subprocess.PIPE)
        self.port = int(self.p.stdout.readline())
    def records(self):
        return [json.loads(l) for l in open(self.log)] if os.path.exists(self.log) else []
    def stop(self):
        self.p.kill()
        self.p.wait()

def guest(work, build, port, commands, extra=[], wrap=[], tag="tcp"):
    steps = nwork.UP + [nwork.ex("route", "ip route add 192.0.2.0/24 via 10.77.0.1 && echo ok", "ok")]
    for i, c in enumerate(commands):
        steps.append(("t%d" % i, c, lambda got: None))
    # lost closing segments are still being resent when the last client has exited
    steps.append(nwork.ex("settle", "sleep 4 && echo ok", "ok"))
    return ntest.sup_run(work, build, steps, extra=["--tcp-allow", "%s:9000=127.0.0.1:%d" % (GUEST_VIEW, port)] + extra, wrap=wrap, tag=tag)

def gate(work, name):
    with tempfile.TemporaryDirectory() as d:
        srv = Server(d)
        try:
            runs = []
            for _ in range(2):
                before = len(srv.records())
                out = [reference(work + "/tcpc", srv.port, p) for p in SETS[name]]
                time.sleep(0.3)
                runs.append((out, sorted(json.dumps(r, sort_keys=True) for r in srv.records()[before:])))
        finally:
            srv.stop()
    if runs[0] != runs[1] or len(runs[0][1]) != len(SETS[name]) or not all(runs[0][0]):
        sys.exit("GATE FAILS %s: %r" % (name, runs))
    print("gate %s: %d plans, the same twice directly" % (name, len(SETS[name])))

def main():
    if sys.argv[1] == "gate":
        return gate(sys.argv[2], sys.argv[3])
    work, build, plans = sys.argv[1], sys.argv[2], sys.argv[3:]
    extra = []
    if plans and plans[-1] in SETS:
        plans = plans[:-1] + SETS[plans[-1]]
    if os.environ.get("TCP_PCAP"):
        extra = ["--pcap", os.environ["TCP_PCAP"]]
    if plans and plans[0].startswith("--lose="):
        extra += ["--tcp-lose", plans.pop(0)[7:]]
    with tempfile.TemporaryDirectory() as d:
        srv = Server(d)
        try:
            want = [reference(work + "/tcpc", srv.port, p) for p in plans]
            # the server writes its record after the client has finished: wait for
            # them all, or one is counted as spore's
            until = time.time() + 3
            while len(srv.records()) < len(plans) and time.time() < until:
                time.sleep(0.05)
            before = len(srv.records())
            rep, answers = guest(work, build, srv.port, ["tcpc %s 9000 %s" % (GUEST_VIEW, p) for p in plans], extra=extra)
            time.sleep(0.3)
            recs = srv.records()
        finally:
            srv.stop()
    ref_recs, our_recs = recs[:before], recs[before:]
    key = lambda r: json.dumps(r, sort_keys=True)
    bad = 0
    for i, p in enumerate(plans):
        got = answers.get("t%d" % i, "(none)")
        mine = [r for r in our_recs if r["plan"] == p]
        theirs = [r for r in ref_recs if r["plan"] == p]
        ok = got == want[i] and sorted(map(key, mine)) == sorted(map(key, theirs))
        bad += not ok
        print("%s %s\n   guest:  %s\n   direct: %s\n   server saw %s\n   directly %s" % ("ok " if ok else "FAIL", p, got, want[i], mine, theirs) if not ok else "ok  %s  %s" % (p, got))
    print("%d of %d as direct; connections %d, resets %d, frames lost on purpose %d; drops: %s" % (len(plans) - bad, len(plans), rep["tcp_connections"], rep["tcp_resets"], rep["tcp_lost_frames"], rep["net_drops"] or "none"))
    if "--tcp-lose" in extra and not rep["tcp_lost_frames"]:
        sys.exit("FAIL no frame was lost: the loss rules did nothing")
    sys.exit(1 if bad else 0)

if __name__ == "__main__":
    try:
        main()
    except dwork.Failed as e:
        sys.exit("FAIL %s" % e)
