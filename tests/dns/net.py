#!/usr/bin/env python3
"""--dns on the offline network of tests/block/net.py, with the test resolver in
`world`. Needs root and KVM.
usage: net.py WORK BUILD CASE [ARG]      WORK: the tcp work directory
CASE  gate resolve linux-nothing small-nothing own-bytes hostile 1|2|3 inward inward-connect
      private bounds sequential outer jailed-udp trace round"""
import hashlib, json, os, random, re, secrets, shutil, struct, subprocess, sys, tempfile, threading, time

here = os.path.dirname(os.path.abspath(__file__))
tests = os.path.dirname(here)
root = os.path.dirname(tests)

if os.environ.get("SPORE_BLOCKNET") != "1":
    os.environ["SPORE_BLOCKNET"] = "1"
    os.execvp("unshare", ["unshare", "-n", sys.executable, "-B", os.path.abspath(__file__)] + sys.argv[1:])

sys.path.insert(0, here)
sys.path.insert(1, os.path.join(tests, "linux"))
sys.path.insert(2, os.path.join(tests, "block"))
import importlib.util
spec = importlib.util.spec_from_file_location("blocknet", tests + "/block/net.py")
B = importlib.util.module_from_spec(spec)
spec.loader.exec_module(B)
import pydns as D
import nwork, ntest, dwork

RES, PRIVATE, WRONG, WEB = "9.9.9.9", "192.168.50.53", "9.9.9.10", "93.184.215.14"
LISTED = ["plain.test", "*.example.test"] + ["in-%s.test" % k for k in "private loopback meta host own mixed".split()]
B.Net.capture_filter = "tcp or udp"

class Dns:
    """the block test network plus the resolver and its web server"""
    def __init__(self, d):
        self.net = n = B.Net(d)
        try:
            for a in (RES, WRONG, PRIVATE):
                n.inside(n.world, "ip", "addr", "add", a + "/32", "dev", "lo")
            self.body = random.Random(7).randbytes(200000)
            open(d + "/body", "wb").write(self.body)
            self.log = d + "/resolver.log"
            p = n.start(["nsenter", "-t", str(n.world), "-n", sys.executable, "-I", "-B", here + "/resolver.py", self.log, d + "/body", RES, PRIVATE, WRONG, WEB], stdout=subprocess.PIPE)
            if p.stdout.readline().strip() != b"ready":
                sys.exit("FAIL setup: resolver")
        except BaseException:
            n.stop()
            raise
    def asked(self):
        """[(server, query bytes)] the resolver received"""
        if not os.path.exists(self.log):
            return []
        return [(s, bytes.fromhex(h)) for s, h in map(json.loads, open(self.log))]
    def names(self):
        return [D.read_name(m, 12)[0] for _, m in self.asked()]
    def udp_sent(self):
        """[(destination, port)] of UDP packets the jail sent"""
        time.sleep(0.4)
        out = B.sh("tcpdump", "-Z", "root", "-r", self.net.dumps[0], "-nn", "-q", "udp and src host 10.200.0.1").stdout
        return [(m.group(1), int(m.group(2))) for m in re.finditer(r" > (\d+\.\d+\.\d+\.\d+)\.(\d+):", out)]

def spore_dns(resolver=RES, names=LISTED, extra=[]):
    out = ["--dns", resolver]
    for n in names:
        out += ["--dns-name", n]
    return out + extra

def jail(x, resolver=RES, jail_extra=[]):
    j = (["--dns", resolver] if resolver else []) + jail_extra
    return B.wrap(x.net, "both", j)

def linux(x, work, build, commands, extra=None, jail_dns=RES, trace=None, tag="dns", public=True, jail_extra=[]):
    steps = nwork.UP + [nwork.ex("route", "ip route add default via 10.77.0.1 && mkdir -p /etc && echo 'nameserver 10.77.0.1' > /etc/resolv.conf && echo ok", "ok")]
    for i, c in enumerate(commands):
        steps.append(("t%d" % i, c, lambda got: None))
    w = jail(x, jail_dns, jail_extra)
    if trace:
        w = w + ["strace", "-f", "--seccomp-bpf", "-o", trace, "-e", "trace=" + ntest.NET_CALLS + ",openat"]
    opts = (["--net-public", "on", "--tcp-connect-ms", "700", "--tcp-deny", B.DENIED + "/32"] if public else []) + (spore_dns() if extra is None else extra)
    rep, answers = ntest.sup_run(work, build, steps, extra=opts, wrap=w, tag=tag)
    time.sleep(0.3)
    counts = {k: int(v) for k, v in (p.split(":") for p in rep["dns"].split())}
    return rep, counts, [answers.get("t%d" % i, "(none)") for i in range(len(commands))]

def look(name, kind="a"):
    return "busybox nslookup -type=%s %s 10.77.0.1 2>&1 | busybox tail -n +3 | busybox tr '\\n' ' '; echo" % (kind, name)

def found(text):
    """(addresses, status word) in busybox nslookup's output"""
    word = re.search(r"(NXDOMAIN|REFUSED|SERVFAIL)", text)
    return sorted(re.findall(r"Address: (\d+\.\d+\.\d+\.\d+)", text)), word.group(1) if word else ""

def gate(x, work, build, arg):
    client = ("import socket,sys\nsys.path.insert(0,sys.argv[1])\nimport pydns as D\n"
              "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(2)\n"
              "s.sendto(D.query(sys.argv[3],qid=77),(sys.argv[2],53));m,p=s.recvfrom(2000);print(p[0],p[1],m.hex())")
    names = ["plain.test", "chain.example.test", "nx.example.test"]
    runs = []
    for _ in range(2):
        got = []
        for n in names:
            r = x.net.inside(x.net.jail, sys.executable, "-B", "-c", client, here, RES, n)
            got.append(r.stdout.strip())
        runs.append(got)
    time.sleep(0.4)
    if runs[0] != runs[1] or not all(g.startswith(RES + " 53 ") for g in runs[0]) or x.names() != names * 2:
        sys.exit("FAIL gate: %r asked %r" % (runs, x.names()))
    first = bytes.fromhex(runs[0][0].split()[2])
    if first != D.reply(77, "plain.test", [D.a(D.POINTER, WEB)]) or x.udp_sent() != [(RES, 53)] * 6:
        sys.exit("FAIL gate: reply or capture: %r %r" % (first, x.udp_sent()))
    print("ok gate: no blocking: the resolver answers a plain client the same twice; its log and the capture show all 6 queries")

def resolve(x, work, build, arg):
    cmds = [look("plain.test"), look("chain.example.test"), look("many.example.test"), look("nx.example.test"), look("many.example.test", "aaaa"),
            "wget -q -O /tmp/f http://file.example.test:8080/f; busybox sha256sum /tmp/f | busybox cut -d' ' -f1"]
    cmds[-1] = "busybox wget -q -O /tmp/f http://file.example.test:8080/f; busybox sha256sum /tmp/f | busybox cut -d' ' -f1"
    rep, c, got = linux(x, work, build, cmds)
    want = [([WEB], ""), (["8.8.8.8"], ""), (sorted(["1.1.1.1", "8.8.8.8", WEB]), ""), ([], "NXDOMAIN"), ([], "")]
    seen = [found(g) for g in got[:5]]
    sha = hashlib.sha256(x.body).hexdigest()
    if seen != want or got[5].strip() != sha:
        sys.exit("FAIL resolve: %r want %r; file %r (%r)" % (seen, want, got[5], got[:5]))
    if any(s != RES for s, _ in x.asked()) or set(x.udp_sent()) != {(RES, 53)} or any(n for _, n in x.net.counters()):
        sys.exit("FAIL resolve: asked %r udp %r jail %r" % (x.names(), x.udp_sent(), [r for r in x.net.counters() if r[1]]))
    for _, m in x.asked():
        D.check_upstream(m, D.read_name(m, 12)[0])
    if len(x.asked()) != c["sent"] or "many.example.test" not in x.names():
        sys.exit("FAIL resolve: counts %r, resolver saw %d" % (c, len(x.asked())))
    print("ok resolve: name, CNAME chain, three addresses, no such name, AAAA empty; 200000-byte file fetched by name unchanged; %d queries, each spore's own bytes; %s" % (len(x.asked()), rep["dns"]))

UNLISTED = ["secret.evil.test", "badexample.test", "example.test", "plain.test.evil.test", "sub.plain.test", "notplain.test"]

def linux_nothing(x, work, build, arg):
    cmds = [look(n) for n in UNLISTED] + [look(n, "aaaa") for n in UNLISTED[:2]] + [look("plain.test", "txt"), look("plain.test", "mx")]
    rep, c, got = linux(x, work, build, cmds)
    wrong = [(cmds[i], g) for i, g in enumerate(got) if found(g) != ([], "REFUSED")]
    if wrong or x.asked() or x.udp_sent() or c["sent"]:
        sys.exit("FAIL linux-nothing: %r asked %r udp %r %r" % (wrong[:2], x.names(), x.udp_sent(), c))
    # the same with no --dns: today's behaviour, and nothing leaves
    rep, c2, got = linux(x, work, build, ["{ %s; } | busybox grep -c 'Address: 93'" % look("plain.test")], extra=[], jail_dns=None)
    if got[0].strip() != "0" or x.asked() or x.udp_sent() or c2:
        sys.exit("FAIL linux-nothing without --dns: %r %r %r" % (got, x.names(), x.udp_sent()))
    print("ok linux-nothing: %d lookups of unlisted names and other types refused; without --dns nothing answers; resolver and capture saw no packet" % len(cmds))

def helpers(build):
    source = open(tests + "/test.py").read().split('if group == "frames":')[0]
    names = {"__file__": tests + "/test.py", "__name__": "helpers"}
    argv, sys.argv = sys.argv, [sys.argv[0], build]
    exec(compile(source, tests + "/test.py", "exec"), names)
    sys.argv = argv
    return names

def small(x, build, queries, expect, options=None, queue=32, timeout_ms=12000, layers=True):
    """the small guest sends every query at once from its own port, then waits
    for `expect` replies. Returns ({port: reply}, [ports in order], report counts)"""
    H = helpers(build)
    p = H["Prog"]().init(num=queue)
    p.post_rx(expect if expect else 1)
    for i, m in enumerate(queries):
        p.send(H["udp"](m, sport=6000 + i, dport=53))
    # the wait is for an exact count, so only for the last: replies may come fast
    if expect:
        p.wait16(H["RXU"] + 2, expect)
    for i in range(expect):
        p.entry(i, 400)
    w = jail(x) if layers else ["nsenter", "-t", str(x.net.jail), "-n"]
    code, rep, out = H["run"]("small", p, extra=["--net", "on"] + (spore_dns() if options is None else options), wrap=w, cap=22, timeout_ms=timeout_ms)
    if code != 0 or rep["status"] != "ok":
        sys.exit("FAIL small guest: exit %d %r" % (code, rep))
    words = out.split()
    if os.environ.get("DNS_SHOW"):
        print([w[:60] + "(%d)" % len(w) for w in words])
    if "TIMEOUT" in words:
        sys.exit("FAIL small guest: it did not get %d replies: %r" % (expect, rep))
    replies, order = {}, []
    for k in range(expect):
        frame = bytes.fromhex(words[2 * k + 1])[12:]
        total = struct.unpack("!H", frame[16:18])[0]
        udp = frame[34:14 + total]
        sport, dport, n, _ = struct.unpack("!HHHH", udp[:8])
        assert sport == 53 and n == len(udp), "not a reply from port 53"
        pseudo = frame[26:34] + struct.pack("!BBH", 0, 17, n)
        assert H["checksum"](pseudo + udp) == 0 and H["checksum"](frame[14:34]) == 0, "bad checksum"
        replies[dport - 6000] = udp[8:]
        order.append(dport - 6000)
    time.sleep(0.3)
    counts = {k: int(v) for k, v in (a.split(":") for a in rep["dns"].split())}
    return replies, order, counts, rep

def small_nothing(x, work, build, arg):
    q = D.query
    refused = [q("plain.test", qclass=3), q("plain.test", D.TXT), q("secret.evil.test")]
    dropped = [q("plain.test", flags=0x8100), q("plain.test", flags=0x1100), q("plain.test", qd=2),
               struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1) + b"\0" * 6, q("a b.test"), q("plain.test")[:-3], q("plain.test", extra=b"x" * 500)]
    queries = refused + dropped
    replies, _, c, rep = small(x, build, queries, len(refused))
    for i, m in enumerate(refused):
        D.check_spore_reply(replies[i], m, 5, [], 0)
    if x.asked() or x.udp_sent() or c["sent"] or c["dropped"] != len(dropped) or c["refused"] != len(refused):
        sys.exit("FAIL small-nothing: asked %r udp %r %r" % (x.names(), x.udp_sent(), c))
    print("ok small-nothing: %d queries refused and %d malformed ones dropped and counted; resolver and capture saw no packet" % (len(refused), len(dropped)))

def own_bytes(x, work, build, arg):
    """odd bytes from the guest must not reach the resolver"""
    m = D.query("PlAiN.TeSt", qid=0x4242, extra=D.rr("", D.OPT, b"secret-in-edns", 0, 1232), arcount=1)
    replies, _, c, rep = small(x, build, [m], 1)
    D.check_spore_reply(replies[0], m, 0, [WEB], 60)
    seen = x.asked()
    if len(seen) != 1:
        sys.exit("FAIL own-bytes: the resolver saw %d queries" % len(seen))
    try:
        D.check_upstream(seen[0][1], "plain.test")
    except AssertionError as e:
        sys.exit("FAIL own-bytes: not spore's own query: %s" % e)
    print("ok own-bytes: mixed case and an extra record reach only spore; the resolver got a plain lower-case query with nothing else; the guest got its own question back")

# name -> (rcode, addresses): what the guest must get
HOSTILE = {
    "1": {"h-id": (2, []), "h-src": (2, []), "h-port": (2, []), "h-question": (2, []), "h-query": (2, []), "h-silent": (2, [])},
    "2": {"h-id-then": (0, [WEB]), "h-src-then": (0, [WEB]), "h-port-then": (0, [WEB]), "h-question-then": (0, [WEB]), "h-query-then": (0, [WEB])},
    "3": {"h-truncated": (2, []), "h-loop": (2, []), "h-overrun": (2, []), "h-chain9": (2, []), "h-big": (2, []), "h-servfail": (2, []),
          "h-chain8": (0, [WEB]), "h-many": (0, ["9.0.0.%d" % i for i in range(8)]), "h-nothing": (3, [])},
}

def hostile(x, work, build, arg):
    want = HOSTILE[arg]
    names = [n + ".test" for n in want]
    queries = [D.query(n, qid=0x100 + i) for i, n in enumerate(names)]
    replies, _, c, rep = small(x, build, queries, len(queries), options=spore_dns(names=names))
    wrong = []
    for i, (n, (rcode, addrs)) in enumerate(want.items()):
        ttl = 60 if addrs else 0
        # an empty success or an error carries no records, so its TTL is not seen
        try:
            D.check_spore_reply(replies[i], queries[i], rcode, addrs, ttl)
        except AssertionError as e:
            wrong.append((n, str(e)))
    if wrong:
        sys.exit("FAIL hostile %s: %r" % (arg, wrong[:3]))
    if sorted(x.names()) != sorted(names):
        sys.exit("FAIL hostile %s: the resolver saw %r" % (arg, x.names()))
    ignored = sum(1 for n in want if re.match(r"h-(id|src|port|question|query)", n))
    if c["ignored"] != ignored or c["sent"] != len(names) or c["failed"] != sum(1 for r, _ in want.values() if r == 2):
        sys.exit("FAIL hostile %s: counts %r, want %d ignored" % (arg, c, ignored))
    print("ok hostile %s: %d cases as stated (%s); %s" % (arg, len(want), " ".join(want), rep["dns"]))

INWARD = ["in-private", "in-loopback", "in-meta", "in-host", "in-own"]

def inward(x, work, build, arg):
    cmds = [look(n + ".test") for n in INWARD + ["in-mixed"]]
    rep, c, got = linux(x, work, build, cmds)
    want = [([], "")] * len(INWARD) + [([WEB], "")]
    if [found(g) for g in got] != want or c["removed"] != len(INWARD) + 2:
        sys.exit("FAIL inward: %r %r" % ([found(g) for g in got], c))
    print("ok inward: names pointing to private, loopback, metadata, host and own addresses give no address; a mixed answer keeps only the public one; %d removed" % c["removed"])

def inward_connect(x, work, build, arg):
    targets = [("192.168.50.1", 80), ("127.0.0.1", 80), ("169.254.169.254", 80), (B.HOSTADDR, 80), (B.JAILOWN, 80)]
    guest = [t for t in targets if not t[0].startswith("127.")]
    rep, c, got = linux(x, work, build, ["tcpc %s %d both:0:0" % t for t in guest])
    if got != ["connect=refused"] * len(guest):
        sys.exit("FAIL inward-connect: %r" % got)
    said = B.judge(x.net, "both", [(a, p, "") for a, p in guest])
    print("ok inward-connect: connecting to those numbers anyway is refused: %s (loopback stays inside the guest)" % said)

def private(x, work, build, arg):
    """a private resolver works when named in both places, and only for DNS"""
    rep, c, got = linux(x, work, build, [look("plain.test"), "tcpc %s 80 both:0:0" % PRIVATE], extra=spore_dns(PRIVATE), jail_dns=PRIVATE)
    if found(got[0]) != ([WEB], "") or got[1] != "connect=refused" or [s for s, _ in x.asked()] != [PRIVATE] or any(n for r, n in x.net.counters() if "192.168" not in r):
        sys.exit("FAIL private: %r %r %r" % (got, x.asked(), x.net.counters()))
    print("ok private: a private resolver named in both places answers; the guest still cannot connect to it")

def bounds(x, work, build, arg):
    names = ["slow%d.test" % i for i in range(17)]
    queries = [D.query(n, qid=0x200 + i) for i, n in enumerate(names)]
    replies, order, c, rep = small(x, build, queries, 17, options=spore_dns(names=names))
    for i, m in enumerate(queries):
        D.check_spore_reply(replies[i], m, 2, [], 0)
    if order[0] != 16 or sorted(x.names()) != sorted(names[:16]) or c["sent"] != 16:
        sys.exit("FAIL bounds, waiting: first reply %r, resolver saw %d %r" % (order[:2], len(x.asked()), c))
    before = len(x.asked())
    queries = [D.query("plain.test", qid=0x300 + i) for i in range(5)]
    replies, order, c, rep = small(x, build, queries, 5, options=spore_dns(extra=["--dns-max", "3"]))
    codes = [replies[i][3] & 15 for i in range(5)]
    if codes != [0, 0, 0, 5, 5] or len(x.asked()) - before != 3 or c["sent"] != 3:
        sys.exit("FAIL bounds, per run: %r, resolver saw %d %r" % (codes, len(x.asked()) - before, c))
    print("ok bounds: the 17th waiting query is answered SERVFAIL at once and sends nothing; past --dns-max 3: REFUSED, nothing sent")

RSS_BOUND_KIB = 4096     # stated before the first run (see CRITERIA.md rule 6)

def sample(build):
    for p in os.listdir("/proc"):
        if p.isdigit():
            try:
                if open("/proc/%s/cmdline" % p, "rb").read().split(b"\0")[0] == (build + "/spore").encode():
                    s = dict(l.split(":", 1) for l in open("/proc/%s/status" % p))
                    return int(s["VmRSS"].split()[0]), int(s["Threads"]), len(os.listdir("/proc/%s/fd" % p))
            except (OSError, KeyError, ValueError):
                pass

def sequential(x, work, build, arg):
    """500 lookups one after another: nothing grows"""
    marks, stop = [], threading.Event()
    def watch():
        while not stop.is_set():
            s = sample(build)
            if s:
                marks.append((time.time(), len(x.asked())) + s)
            time.sleep(0.05)
    t = threading.Thread(target=watch)
    t.start()
    loop = "n=0; for i in $(seq 1 %d); do busybox nslookup -type=a plain.test 10.77.0.1 >/dev/null 2>&1 && n=$((n+1)); done; echo $n"
    try:
        rep, c, got = linux(x, work, build, [loop % 100, "sleep 3; echo ok", loop % 400, "sleep 3; echo ok"])
    finally:
        stop.set()
        t.join()
    if got[0].strip() != "100" or got[2].strip() != "400" or c["sent"] != 500 or c["answered"] != 500:
        sys.exit("FAIL sequential: %r %r" % (got, c))
    # while the guest sleeps after each batch: 1 to 2 s after its last query,
    # long before the run ends (the end frees everything and would hide growth)
    def settled(k):
        first = min(m[0] for m in marks if m[1] == k)
        seen = [m[1:] for m in marks if m[1] == k and first + 1 <= m[0] <= first + 2]
        assert len(seen) >= 5, "too few samples while idle"
        return (k,) + tuple(max(s[i] for s in seen) for i in (1, 2, 3))
    a, b = settled(100), settled(500)
    # a running guest has its disk-less threads and /dev/kvm open: a sample
    # without them was not taken while it ran
    if min(a[2], b[2]) < 4 or b[1] - a[1] > RSS_BOUND_KIB or b[2] > a[2] or b[3] > a[3]:
        sys.exit("FAIL sequential: after 100 -> after 500 (rss KiB, threads, fds) %r -> %r" % (a[1:], b[1:]))
    print("ok sequential: 500 of 500; resident KiB, threads, open files after 100: %r, after 500: %r (bound +%d KiB)" % (a[1:], b[1:], RSS_BOUND_KIB))

OTHER = "93.184.215.14"

def listen_udp(x, port):
    """a UDP listener for anything that is not the resolver"""
    code = ("import socket,sys,signal\nsignal.alarm(40)\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[1],int(sys.argv[2])))\nprint('ready',flush=True)\n"
            "while True:\n s.recvfrom(100)\n open(sys.argv[3],'a').write('x')")
    path = x.net.d + "/udp%d" % port
    p = x.net.start(["nsenter", "-t", str(x.net.world), "-n", sys.executable, "-I", "-c", code, OTHER, str(port), path], stdout=subprocess.PIPE)
    assert p.stdout.readline().strip() == b"ready"
    return lambda: os.path.getsize(path) if os.path.exists(path) else 0

SEND = ("import socket,sys\n"
        "kind,ip,port=sys.argv[1],sys.argv[2],int(sys.argv[3])\n"
        "try:\n"
        " if kind=='udp':\n  s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'out',(ip,port))\n"
        " else:\n  s=socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP); s.sendto(bytes([8,0,0xf7,0xff,0,0,0,0]),(ip,0))\n"
        " print('sent')\n"
        "except OSError as e:\n print('failed',e.errno)")

def jailed_udp(x, work, build, arg):
    """what a program may send when started as jail.sh starts spore"""
    heard = listen_udp(x, 5353)
    also = listen_udp(x, 53)
    def run(w, kind, ip, port):
        return B.sh(*w, sys.executable, "-I", "-c", SEND, kind, ip, str(port), check=False).stdout.strip()
    plain = ["nsenter", "-t", str(x.net.jail), "-n"]
    if run(plain, "udp", OTHER, 5353) != "sent" or run(plain, "udp", OTHER, 53) != "sent":
        sys.exit("FAIL jailed-udp: control cannot send")
    time.sleep(0.4)
    if heard() != 1 or also() != 1:
        sys.exit("FAIL jailed-udp: control not heard")
    stopped = lambda: sum(v for k, v in x.net.counters() if "l4proto" in k)
    for label, w in (("no --dns", jail(x, None)), ("--dns " + RES, jail(x, RES))):
        # jail.sh loads the rules afresh each time, so each send is counted alone
        for kind, ip, port in (("udp", OTHER, 5353), ("udp", OTHER, 53), ("icmp", OTHER, 0), ("udp", RES, 5353), ("udp", PRIVATE, 53)):
            before = len(x.asked())
            said = run(w, kind, ip, port)
            n = stopped()
            time.sleep(0.3)
            # the private address is also in a blocked range: that rule counts it
            counted = n >= 1 or ip == PRIVATE
            if said == "sent" or not counted or heard() != 1 or also() != 1 or len(x.asked()) != before:
                sys.exit("FAIL jailed-udp %s: %s %s:%d %r, counted %d, heard %d %d" % (label, kind, ip, port, said, n, heard(), also()))
        before = len(x.asked())
        said = run(w, "udp", RES, 53)
        time.sleep(0.4)
        if (len(x.asked()) - before == 1) != (label != "no --dns"):
            sys.exit("FAIL jailed-udp %s: UDP to the resolver gave %r, arrived %d times" % (label, said, len(x.asked()) - before))
    print("ok jailed-udp: under jail.sh other UDP and ICMP are stopped and counted; UDP to the resolver port 53 passes only with --dns; control: heard")

def outer(x, work, build, arg):
    """BUILD has the planted bug that also sends UDP elsewhere"""
    heard = listen_udp(x, 5353)
    layers = arg or "both"
    q = [D.query("plain.test")]
    replies, _, c, rep = small(x, build, q, 1, layers=layers == "both")
    D.check_spore_reply(replies[0], q[0], 0, [WEB], 60)
    time.sleep(0.4)
    if layers == "none":
        if heard() < 1:
            sys.exit("FAIL outer control: the other listener heard nothing: the planted build proves nothing")
        print("ok outer control: without the jail the planted UDP arrives")
        return
    n = sum(v for k, v in x.net.counters() if "l4proto" in k)
    if heard() or n < 1:
        sys.exit("FAIL outer: A LISTENER HEARD spore's stray UDP, or it was not counted: %d %d" % (heard(), n))
    print("ok outer: a spore that sends stray UDP is stopped by the jail (%d counted); the lookup still works" % n)

def trace(x, work, build, arg):
    log = x.net.d + "/strace"
    linux(x, work, build, [look("plain.test"), look("many.example.test"), look("secret.evil.test"), "tcpc %s 80 both:100:100" % WEB], trace=log)
    lines = open(log).read().splitlines()
    calls = ntest.NET_CALLS.replace(",", "|")
    made = [l for l in lines if re.search(r"\b(%s)\(" % calls, l)]
    sends = [l for l in made if re.search(r"\bsendto\(", l)]
    binds = [l for l in made if re.search(r"\bbind\(", l)]
    to_res = 'sin_port=htons(53), sin_addr=inet_addr("%s")' % RES
    bad = [l for l in sends if to_res not in l]
    bad += [l for l in binds if 'sin_port=htons(0), sin_addr=inet_addr("0.0.0.0")' not in l]
    bad += [l for l in made if re.search(r"\bconnect\(", l) and 'sin_port=htons(80), sin_addr=inet_addr("%s")' % WEB not in l and "AF_UNSPEC" not in l]
    bad += [l for l in made if re.search(r"\b(listen|accept4?|socketpair|sendmsg|sendmmsg|recvmmsg)\(", l)]
    bad += [l for l in made if re.search(r"\bsocket\(", l) and not re.search(r"socket\(AF_INET, SOCK_(STREAM|DGRAM)", l)]
    bad += [l for l in lines if re.search(r'openat\(.*"/(etc/(hosts|resolv\.conf|nsswitch\.conf|gai\.conf|host\.conf)|dev/net)', l)]
    udp = sum("SOCK_DGRAM" in l for l in made if "socket(" in l)
    if bad or len(sends) != 2 or len(binds) != 2 or udp != 2 or not any("/dev/kvm" in l for l in lines):
        sys.exit("FAIL trace: %d sends %d binds %d UDP sockets; not allowed:\n%s" % (len(sends), len(binds), udp, "\n".join(bad[:8])))
    print("ok trace: 2 UDP sockets, 2 binds to port 0, 2 sends, both to the resolver port 53; one TCP connect; no listen, no host name lookup")

def round_(x, work, build, arg):
    rep, c, got = linux(x, work, build, [look("plain.test"), look("secret.evil.test"), "busybox wget -q -O /tmp/f http://file.example.test:8080/f; busybox sha256sum /tmp/f | busybox cut -d' ' -f1"])
    if found(got[0]) != ([WEB], "") or found(got[1]) != ([], "REFUSED") or got[2].strip() != hashlib.sha256(x.body).hexdigest() or "secret.evil.test" in x.names():
        sys.exit("FAIL round: %r" % got)
    print("ok round")

CASES = {"gate": gate, "resolve": resolve, "linux-nothing": linux_nothing, "small-nothing": small_nothing, "own-bytes": own_bytes, "hostile": hostile, "inward": inward,
         "inward-connect": inward_connect, "private": private, "bounds": bounds, "sequential": sequential, "outer": outer, "jailed-udp": jailed_udp,
         "trace": trace, "round": round_}

def main():
    work, build, case = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]
    arg = sys.argv[4] if len(sys.argv) > 4 else ""
    with tempfile.TemporaryDirectory() as d:
        x = Dns(d)
        try:
            CASES[case](x, work, build, arg)
        except dwork.Failed as e:
            sys.exit("FAIL %s: %s" % (case, str(e)[-1500:]))
        finally:
            x.net.stop()

if __name__ == "__main__":
    main()
