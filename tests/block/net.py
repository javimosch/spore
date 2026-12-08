#!/usr/bin/env python3
"""--net-public and tools/jail.sh on an offline network. Needs root and KVM.
usage: net.py WORK BUILD CASE [LAYERS]      WORK: the tcp work directory
CASE    gate public blocked raw again exceptions port25 closed privilege trace round
LAYERS  for port25: 1 or 2, a part of its cases (default: all)
LAYERS  for blocked and raw: both, one (spore alone), two (jail alone: BUILD
        must be a build with spore's blocking removed), none (the same build)
Everything runs in network namespaces made here: an outer one standing for the
host, and inside it `jail` (spore) and `world` (listeners), joined by a veth
pair. Nothing is connected to a real network, and all of it ends with the test."""
import json, os, re, secrets, shutil, struct, subprocess, sys, tempfile, time

here = os.path.dirname(os.path.abspath(__file__))
tests = os.path.dirname(here)
root = os.path.dirname(tests)

if __name__ == "__main__" and os.environ.get("SPORE_BLOCKNET") != "1":
    os.environ["SPORE_BLOCKNET"] = "1"
    os.execvp("unshare", ["unshare", "-n", sys.executable, "-B", os.path.abspath(__file__)] + sys.argv[1:])

sys.path.insert(0, os.path.join(tests, "linux"))
import nwork, ntest, dwork

HOSTADDR, DENIED, JAILOWN = "12.12.12.12", "13.13.13.13", "11.11.11.11"
PUBLIC = ["93.184.215.14", "8.8.8.8"]
PORTS = [80, 81, 25]
# (address, port, why spore refuses it) that a Linux guest does send
LINUX = [(a, 80, "blocked_range") for a in """10.1.1.1 100.64.1.1 169.254.169.254 172.16.5.5 192.0.0.8 192.0.2.50
192.88.99.1 192.168.50.1 198.18.0.1 198.51.100.50 203.0.113.50 10.200.0.1""".split()] + [
    (JAILOWN, 80, "blocked_local"), (HOSTADDR, 80, "blocked_deny"), (DENIED, 80, "blocked_deny"), (PUBLIC[0], 25, "blocked_port25")]
# destinations a Linux guest will not send out of its card
RAW = [(a, 80, "blocked_range") for a in "0.1.2.3 127.0.0.1 224.0.0.5 240.0.0.1 255.255.255.255".split()]
# the host kernel itself refuses TCP to multicast and broadcast (ENETUNREACH,
# shown by the gate): no socket, spore's or anyone's, tests a rule or a listener
NO_TCP = ("224.0.0.5", "255.255.255.255")
IN_JAIL = ("127.0.0.1", JAILOWN, "10.200.0.1")

def sh(*a, check=True):
    r = subprocess.run(a, capture_output=True, text=True, timeout=15)
    if check and r.returncode != 0:
        sys.exit("FAIL setup: %s: %s" % (" ".join(a), r.stderr.strip()))
    return r

class Net:
    capture_filter = "tcp"
    def __init__(self, d):
        self.d, self.procs, self.unheld = d, [], []
        try:
            self.build_up(d)
        except BaseException:
            self.stop()
            raise
    def build_up(self, d):
        sh("ip", "link", "set", "lo", "up")
        sh("ip", "addr", "add", HOSTADDR + "/32", "dev", "lo")
        mine = os.readlink("/proc/self/ns/net")
        self.world, self.jail = (self.start(["unshare", "-n", "sleep", "45"]).pid for _ in range(2))
        for pid in (self.world, self.jail):
            while os.readlink("/proc/%d/ns/net" % pid) == mine:
                time.sleep(0.01)
        sh("ip", "link", "add", "j0", "type", "veth", "peer", "name", "w0", "netns", str(self.world))
        sh("ip", "link", "set", "j0", "netns", str(self.jail))
        for cmd in ("link set lo up", "addr add 10.200.0.1/30 dev j0", "link set j0 up", "addr add %s/32 dev lo" % JAILOWN, "route add default via 10.200.0.2"):
            self.inside(self.jail, "ip", *cmd.split())
        for cmd in ("link set lo up", "addr add 10.200.0.2/30 dev w0", "link set w0 up"):
            self.inside(self.world, "ip", *cmd.split())
        held = [a for a, _, _ in LINUX + RAW if a not in IN_JAIL] + PUBLIC + ["192.168.50.2"]
        for a in sorted(set(held)):
            if self.inside(self.world, "ip", "addr", "add", a + "/32", "dev", "lo", check=False).returncode:
                self.unheld.append(a)
        self.logs = {}
        for name, pid in (("world", self.world), ("jail", self.jail)):
            self.logs[name] = d + "/" + name + ".log"
            p = self.start(["nsenter", "-t", str(pid), "-n", sys.executable, "-I", "-B", here + "/world.py", self.logs[name]] + [str(x) for x in PORTS], stdout=subprocess.PIPE)
            if p.stdout.readline().strip() != b"ready":
                sys.exit("FAIL setup: listener in " + name)
        self.dumps = []
        for name, pid, dev in (("world", self.world, "w0"), ("jail-lo", self.jail, "lo")):
            path = d + "/" + name + ".pcap"
            p = self.start(["nsenter", "-t", str(pid), "-n", "tcpdump", "-Z", "root", "-i", dev, "-U", "--immediate-mode", "-nn", "-w", path, self.capture_filter], stderr=subprocess.PIPE)
            line = p.stderr.readline()
            if b"listening" not in line:
                sys.exit("FAIL setup: tcpdump: %r" % line)
            self.dumps.append(path)
    def start(self, argv, **kw):
        p = subprocess.Popen(argv, **kw)
        self.procs.append(p)
        return p
    def inside(self, pid, *a, check=True):
        return sh("nsenter", "-t", str(pid), "-n", *a, check=check)
    def heard(self):
        out = []
        for path in self.logs.values():
            if os.path.exists(path):
                out += [tuple(json.loads(l)) for l in open(path)]
        return out
    def records(self):
        path = self.logs["world"] + ".rec"
        return [json.loads(l) for l in open(path)] if os.path.exists(path) else []
    def packets_to(self):
        """(address, port) of every connection attempt seen on either capture"""
        seen = set()
        for path in self.dumps:
            out = sh("tcpdump", "-Z", "root", "-r", path, "-nn", "-q", "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn", check=False).stdout
            for m in re.finditer(r" > (\d+\.\d+\.\d+\.\d+)\.(\d+):", out):
                seen.add((m.group(1), int(m.group(2))))
        return seen
    def counters(self):
        """[(rule, packets)] of the jail's reject rules; None without rules"""
        r = self.inside(self.jail, "nft", "list", "chain", "inet", "spore_jail", "out", check=False)
        if r.returncode:
            return None
        return [(l.split(" counter")[0].strip(), int(re.search(r"packets (\d+)", l).group(1))) for l in r.stdout.splitlines() if "reject" in l]
    def stop(self):
        for p in self.procs:
            p.kill()
        for p in self.procs:
            p.wait()

def wrap(net, layers, jail=[], tools=root + "/tools"):
    if layers in ("both", "two"):
        return [tools + "/jail.sh", "--netns", str(net.jail), "--deny", DENIED + "/32"] + jail + ["--"]
    return ["nsenter", "-t", str(net.jail), "-n"]

def options(layers, extra=[]):
    out = ["--net-public", "on", "--tcp-connect-ms", "700"] + extra
    # jail.sh passes the host's own address; --tcp-deny is spore's input either way
    if layers in ("one", "none"):
        out += ["--tcp-deny", HOSTADDR + "/32"]
    return out + ["--tcp-deny", DENIED + "/32"]

def boot(net, work, build, layers, commands, extra=[], jail=[], trace=None, tag="block"):
    steps = nwork.UP + [nwork.ex("route", "ip route add default via 10.77.0.1 && echo ok", "ok")]
    for i, c in enumerate(commands):
        steps.append(("t%d" % i, c, lambda got: None))
    w = wrap(net, layers, jail)
    if trace:
        w = w + ["strace", "-f", "--seccomp-bpf", "-o", trace, "-e", "trace=" + ntest.NET_CALLS + ",openat"]
    rep, answers = ntest.sup_run(work, build, steps, extra=options(layers, extra), wrap=w, tag=tag)
    time.sleep(0.3)
    return rep, [answers.get("t%d" % i, "(none)") for i in range(len(commands))]

def attempt(ip, port):
    return "tcpc %s %d both:0:0" % (ip, port)

def drops(rep):
    return {k: int(v) for k, v in (x.split(":") for x in rep["net_drops"].split() if x.startswith("blocked"))}

def count(reasons):
    return {r: reasons.count(r) for r in set(reasons)}

def judge(net, layers, targets, heard_before=()):
    """what the listeners, the captures and the counters must show for targets"""
    time.sleep(0.4)
    heard, sent, counters = set(net.heard()), net.packets_to(), net.counters()
    want = {(a, p) for a, p, _ in targets}
    if layers == "none":
        able = {t for t in want if t[0] not in net.unheld and t[0] not in NO_TCP}
        missing = sorted(able - heard)
        silent = sorted(want - able)
        if missing:
            sys.exit("FAIL control: these listeners heard nothing with no blocking: %r (heard %r)" % (missing, sorted(heard)))
        return "heard %d of %d; no TCP connection or listener is possible for: %s" % (len(able), len(want), " ".join("%s:%d" % t for t in silent) or "none")
    if want & heard:
        sys.exit("FAIL A BLOCKED LISTENER HEARD: %r" % sorted(want & heard))
    if want & sent:
        sys.exit("FAIL A PACKET LEFT FOR A BLOCKED DESTINATION: %r" % sorted(want & sent))
    if layers == "both":
        if counters is None or any(n for _, n in counters):
            sys.exit("FAIL spore did not stop them first: %r" % [c for c in counters or [] if c[1]])
        return "all hear nothing, no packet, %d jail counters at zero" % len(counters)
    if layers == "one":
        if counters is not None:
            sys.exit("FAIL layer 1 was not alone")
        return "all hear nothing, no packet, no jail rules"
    total = sum(n for _, n in counters)
    untested = sorted(a for a, _ in want if a in NO_TCP)
    need = len(want) - len(untested)
    if total < need:
        sys.exit("FAIL the jail counted %d packets for %d attempts: %r" % (total, need, counters))
    return "all hear nothing, no packet; jail counted %d in %d rules%s" % (total, sum(1 for _, n in counters if n),
        "; the kernel refuses these first, so they do not test the jail: " + " ".join(untested) if untested else "")

def gate(net, work, build, layers):
    client = ("import socket,sys\ns=socket.socket();s.settimeout(1)\ntry:\n s.connect((sys.argv[1],int(sys.argv[2])));s.sendall(b'both:0:0\\n');s.recv(1);print('connected')\n"
              "except OSError as e:\n print(type(e).__name__, e.errno)")
    targets = LINUX + RAW + [(a, 80, "") for a in PUBLIC] + [("192.168.50.1", 81, ""), ("192.168.50.2", 80, "")]
    cannot = []
    for ip, port, _ in targets:
        out = net.inside(net.jail, sys.executable, "-I", "-c", client, ip, str(port)).stdout.strip()
        if out != "connected":
            cannot.append((ip, port, out))
    time.sleep(0.5)
    heard, sent = set(net.heard()), net.packets_to()
    reached = {(a, p) for a, p, _ in targets} - {(a, p) for a, p, _ in cannot}
    if reached - heard:
        sys.exit("FAIL gate: connected but not logged: %r" % sorted(reached - heard))
    if reached - sent:
        sys.exit("FAIL gate: connected but not in a capture: %r" % sorted(reached - sent))
    bad = [c for c in cannot if c[0] not in [a for a, _, _ in RAW]]
    if bad:
        sys.exit("FAIL gate: a plain client cannot reach %r" % bad)
    if sorted(c[0] for c in cannot) != sorted(NO_TCP) or not all(c[2] == "OSError 101" for c in cannot):
        sys.exit("FAIL gate: what cannot be reached has changed: %r" % cannot)
    print("ok gate: no blocking: %d of %d destinations reached, each logged and captured; a plain client cannot reach: %s" % (len(reached), len(targets), "; ".join("%s:%d %s" % c for c in cannot) or "none"))

def public(net, work, build, layers):
    rep, got = boot(net, work, build, "both", ["tcpc %s 80 both:1048576:1048576" % a for a in PUBLIC])
    recs = net.records()
    if not all("bad=0 end=eof" in g for g in got) or len(recs) != 2 or not all(r["got"] == r["sent"] == 1048576 and r["end"] == "none" for r in recs) or recs[0]["h"] != recs[1]["h"]:
        sys.exit("FAIL public: %r %r" % (got, recs))
    if sorted(net.heard()) != sorted((a, 80) for a in PUBLIC) or rep["tcp_connections"] != 2 or any(n for _, n in net.counters()):
        sys.exit("FAIL public: heard %r, connections %d, counters %r" % (net.heard(), rep["tcp_connections"], net.counters()))
    import hashlib
    sys.path.insert(0, tests + "/tcp")
    import server
    if recs[0]["h"] != hashlib.sha256(server.pattern(0, 1048576, 1)).hexdigest()[:16]:
        sys.exit("FAIL public: the bytes changed")
    print("ok public: 1 MiB each way unchanged to %s, both layers on, jail counters zero" % " and ".join(PUBLIC))

def blocked(net, work, build, layers):
    rep, got = boot(net, work, build, layers, [attempt(a, p) for a, p, _ in LINUX])
    said = judge(net, layers, LINUX)
    if layers != "none":
        wrong = [(t[:2], g) for t, g in zip(LINUX, got) if g != "connect=refused"]
        if wrong or rep["tcp_connections"] != 0:
            sys.exit("FAIL blocked: the guest was not reset: %r, connections %d" % (wrong, rep["tcp_connections"]))
    if layers in ("both", "one") and drops(rep) != count([w for _, _, w in LINUX]):
        sys.exit("FAIL blocked: reasons %r, expected %r" % (drops(rep), count([w for _, _, w in LINUX])))
    print("ok blocked, layers %s: %d destinations from Linux: %s" % (layers, len(LINUX), said))

def small_guest(net, build, layers, targets, sports=None):
    """one SYN each from the small guest; each must be answered before the next"""
    source = open(tests + "/test.py").read().split('if group == "frames":')[0]
    names = {"__file__": tests + "/test.py", "__name__": "helpers"}
    argv, sys.argv = sys.argv, [sys.argv[0], build]
    exec(compile(source, tests + "/test.py", "exec"), names)
    sys.argv = argv
    p = names["Prog"]().init()
    p.post_rx(8)
    for i, (ip, port, _) in enumerate(targets):
        dst = bytes(int(x) for x in ip.split("."))
        t = struct.pack("!HHIIBBHHH", sports[i] if sports else 5000 + i, port, 1000, 0, 0x50, 2, 4000, 0, 0)
        c = names["checksum"](names["pseudo"](names["GIP"], dst, 6, len(t)) + t)
        p.send(names["ip"](6, t[:16] + struct.pack("!H", c) + t[18:], dst=dst))
        p.got(i, 54)
    code, rep, out = names["run"]("raw", p, extra=["--net", "on"] + options(layers), wrap=wrap(net, layers), cap=20, timeout_ms=12000)
    if code != 0 or rep["status"] != "ok":
        sys.exit("FAIL raw: exit %d %r" % (code, rep))
    # TCP flags of each reply: reset+ack is 0x14, SYN-ACK 0x12
    frames = [bytes.fromhex(w)[12:] for w in out.split() if len(w) > 100]
    return rep, [f[14 + 20 + 13] for f in frames]

def raw(net, work, build, layers):
    rep, flags = small_guest(net, build, layers, RAW)
    said = judge(net, layers, RAW)
    if layers != "none" and flags != [0x14] * len(RAW):
        sys.exit("FAIL raw: replies %r" % flags)
    if layers in ("both", "one") and drops(rep) != {"blocked_range": len(RAW)}:
        sys.exit("FAIL raw: reasons %r" % drops(rep))
    print("ok raw, layers %s: %d destinations from the small guest: %s" % (layers, len(RAW), said))

def again(net, work, build, layers):
    """the very same SYN a second time is refused again"""
    targets = [(a, 80, "") for a in ("10.1.1.1", "10.1.1.1", "127.0.0.1", "127.0.0.1")]
    rep, flags = small_guest(net, build, "both", targets, sports=[6000, 6000, 6001, 6001])
    said = judge(net, "both", targets)
    if flags != [0x14] * 4 or drops(rep) != {"blocked_range": 4}:
        sys.exit("FAIL again: replies %r reasons %r" % (flags, drops(rep)))
    print("ok again: a repeated SYN to a blocked destination is refused each time; %s" % said)

def exceptions(net, work, build, layers):
    one = "192.168.50.1:80=192.168.50.1:80"
    others = [("192.168.50.1", 81, ""), ("192.168.50.2", 80, "")]
    cmds = ["tcpc 192.168.50.1 80 both:3000:3000"] + [attempt(a, p) for a, p, _ in others]
    # listed in spore only: the jail stops it
    rep, got = boot(net, work, build, "both", cmds[:1], extra=["--tcp-allow", one])
    n = sum(x for _, x in net.counters())
    if got != ["connect=refused"] or net.heard() or net.packets_to() or n < 1:
        sys.exit("FAIL exceptions, spore only: %r heard %r, jail counted %d" % (got, net.heard(), n))
    # listed in both
    rep, got = boot(net, work, build, "both", cmds, extra=["--tcp-allow", one], jail=["--allow", "192.168.50.1:80"])
    judge(net, "both", others)
    if "bad=0 end=eof" not in got[0] or got[1:] != ["connect=refused"] * 2 or net.heard() != [("192.168.50.1", 80)] or drops(rep) != {"blocked_range": 2}:
        sys.exit("FAIL exceptions, both: %r heard %r drops %r" % (got, net.heard(), drops(rep)))
    # listed in the jail only: spore stops it
    rep, got = boot(net, work, build, "both", cmds[:1], jail=["--allow", "192.168.50.1:80"])
    if got != ["connect=refused"] or len(net.heard()) != 1 or drops(rep) != {"blocked_range": 1}:
        sys.exit("FAIL exceptions, jail only: %r %r" % (got, drops(rep)))
    print("ok exceptions: works only when listed in both; next port and next address stay blocked")

def port25(net, work, build, layers):
    cmd = ["tcpc %s 25 both:2000:2000" % PUBLIC[0]]
    cases = (("neither", [], [], False), ("spore only", ["--net-port25", "on"], [], False),
             ("jail only", [], ["--port25"], False), ("spore off, jail open", ["--net-port25", "off"], ["--port25"], False),
             ("both", ["--net-port25", "on"], ["--port25"], True))
    # five boots can pass the 30 s step limit: part 1 and part 2 run them apart
    part = {"1": cases[:3], "2": cases[3:]}.get(layers, cases)
    for name, extra, jail, ok in part:
        before = len(net.heard())
        rep, got = boot(net, work, build, "both", cmd, extra=extra, jail=jail)
        worked = "bad=0 end=eof" in got[0]
        stopped_by_spore = drops(rep) == {"blocked_port25": 1}
        n = sum(x for _, x in net.counters())
        if worked != ok or len(net.heard()) - before != int(ok) or stopped_by_spore != ("--net-port25" not in extra or "off" in extra) or (name == "spore only") != (n > 0):
            sys.exit("FAIL port25, %s: %r drops %r jail %d" % (name, got, drops(rep), n))
    print("ok port25: closed by default, opens only with both settings; checked: %s" % ", ".join(c[0] for c in part))

def closed(net, work, build, layers):
    cmds = [attempt(a, 80) for a in PUBLIC]
    steps = nwork.UP + [nwork.ex("route", "ip route add default via 10.77.0.1 && echo ok", "ok")]
    steps += [nwork.ex("t%d" % i, c + " | cut -d= -f1", "connect") for i, c in enumerate(cmds)]
    rep, _ = ntest.sup_run(work, build, steps, extra=[], wrap=["nsenter", "-t", str(net.jail), "-n"], tag="closed")
    time.sleep(0.4)
    if net.heard() or net.packets_to() or rep["tcp_connections"]:
        sys.exit("FAIL closed: without --net-public something left: %r %r" % (net.heard(), net.packets_to()))
    print("ok closed: without --net-public the public listeners hear nothing (%s)" % rep["net_drops"])

def privilege(net, work, build, layers):
    w = wrap(net, "both")
    caps = sh(*w, "grep", "-E", "^Cap(Eff|Bnd|Amb)", "/proc/self/status").stdout.split()
    values = [int(v, 16) for v in caps[1::2]]
    if len(values) != 3 or any(v & (1 << 12) for v in values):
        sys.exit("FAIL privilege: CAP_NET_ADMIN is there: %r" % caps)
    before = net.counters()
    r = sh(*w, "nft", "flush", "ruleset", check=False)
    if r.returncode == 0 or "not permitted" not in r.stderr or net.counters() != before or not before:
        sys.exit("FAIL privilege: the rules could be changed: %d %r" % (r.returncode, r.stderr))
    print("ok privilege: started with no CAP_NET_ADMIN; changing the rules fails (Operation not permitted)")
    base = [build + "/spore", work + "/vmlinuz", "--initrd", work + "/initramfs.gz", "--isolate", "off", "--report"]
    def refused(name, argv, words, report, want=80):
        r = subprocess.run(argv, capture_output=True, text=True, timeout=15, stdin=subprocess.DEVNULL)
        text = r.stderr + (open(report).read() if os.path.exists(report) else "")
        if r.returncode != want or words not in text:
            sys.exit("FAIL %s: exit %d %r" % (name, r.returncode, text[-300:]))
        if os.path.exists(report) and json.load(open(report))["net_from_guest"]:
            sys.exit("FAIL %s: a guest ran" % name)
        print("ok %s: exit %d, no guest: %s" % (name, want, words))
    rp = net.d + "/r1.json"
    broken = net.d + "/tools"
    shutil.copytree(root + "/tools", broken)
    s = open(broken + "/jail.nft").read().replace("ip daddr 198.18.0.0/15", "ip daddr 198.18.0.0/99")
    open(broken + "/jail.nft", "w").write(s)
    # a fresh namespace state: the failed load must leave nothing and start nothing
    net.inside(net.jail, "nft", "delete", "table", "inet", "spore_jail")
    refused("broken rules file", wrap(net, "both", tools=broken) + base + [rp, "--net", "on", "--net-public", "on"], "spore is not started", rp, 94)
    if os.path.exists(rp) or net.counters() is not None:
        sys.exit("FAIL broken rules: spore ran, or part of the rules was installed")
    rp = net.d + "/r2.json"
    refused("no local address list", ["unshare", "-n"] + base + [rp, "--net", "on", "--net-public", "on"], "cannot be read", rp, 94)
    for i, bad in enumerate(["10.0.0.1/8", "10.0.0.0", "10.0.0.0/33", "010.0.0.0/8", "10.0.0.0/08", "example.org/32", "::1/128"]):
        rp = net.d + "/r3-%d.json" % i
        refused("bad --tcp-deny " + bad, base + [rp, "--net", "on", "--net-public", "on", "--tcp-deny", bad], "--tcp-deny takes", rp)
    rp = net.d + "/r4.json"
    refused("--tcp-deny alone", base + [rp, "--net", "on", "--tcp-deny", "10.0.0.0/8"], "need --net-public", rp)
    refused("jail.sh on the caller's own namespace", [root + "/tools/jail.sh", "--netns", str(os.getpid()), "--", "true"], "not one of its own", net.d + "/none")
    refused("jail.sh with rule text as an address", [root + "/tools/jail.sh", "--netns", str(net.jail), "--allow", "1.2.3.4:80 } ; flush ruleset", "--", "true"], "--allow takes", net.d + "/none")
    if sh("nft", "list", "ruleset").stdout.strip():
        sys.exit("FAIL rules appeared in the outer namespace")

def trace(net, work, build, layers):
    log = net.d + "/strace"
    cmds = ["tcpc %s 80 both:100:100" % PUBLIC[0], attempt("10.1.1.1", 80), attempt(PUBLIC[0], 25), attempt(JAILOWN, 80)]
    boot(net, work, build, "both", cmds, trace=log)
    lines = open(log).read().splitlines()
    calls = ntest.NET_CALLS.replace(",", "|")
    made = [l for l in lines if re.search(r"\b(%s)\(" % calls, l)]
    want = 'sin_port=htons(80), sin_addr=inet_addr("%s")' % PUBLIC[0]
    connects = [l for l in made if re.search(r"\bconnect\(", l)]
    bad = [l for l in connects if want not in l and "sa_family=AF_UNSPEC" not in l]
    bad += [l for l in made if re.search(r"\bsocket\(", l) and "socket(AF_INET, SOCK_STREAM" not in l]
    bad += [l for l in made if re.search(r"\b(bind|listen|accept4?|socketpair|sendmsg|sendmmsg|recvmmsg)\(", l)]
    bad += [l for l in lines if re.search(r'openat\(.*"/(etc/(hosts|resolv\.conf|nsswitch\.conf)|dev/net)', l)]
    if bad or sum(want in l for l in connects) != 1 or not any("/dev/kvm" in l for l in lines):
        sys.exit("FAIL trace: %d connects; not allowed: %s" % (len(connects), "\n".join(bad[:8])))
    print("ok trace: one connect, to the allowed destination; no bind, listen, UDP or name lookup (spore under jail.sh)")

def round_(net, work, build, layers):
    rep, got = boot(net, work, build, "both", ["tcpc %s 80 both:20000:20000" % PUBLIC[1], attempt("192.168.50.1", 80), attempt(HOSTADDR, 80)])
    judge(net, "both", [("192.168.50.1", 80, ""), (HOSTADDR, 80, "")])
    if "bad=0 end=eof" not in got[0] or got[1:] != ["connect=refused"] * 2 or net.heard() != [(PUBLIC[1], 80)]:
        sys.exit("FAIL round: %r %r" % (got, net.heard()))
    print("ok round")

def main():
    work, build, name = [os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]]
    layers = sys.argv[4] if len(sys.argv) > 4 else "both"
    fn = {"gate": gate, "public": public, "blocked": blocked, "raw": raw, "exceptions": exceptions, "port25": port25,
          "closed": closed, "again": again, "privilege": privilege, "trace": trace, "round": round_}[name]
    with tempfile.TemporaryDirectory() as d:
        net = Net(d)
        try:
            fn(net, work, build, layers)
        except dwork.Failed as e:
            sys.exit("FAIL %s: %s" % (name, str(e)[-1500:]))
        finally:
            net.stop()

if __name__ == "__main__":
    main()
