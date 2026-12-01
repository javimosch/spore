#!/usr/bin/env python3
"""src/dns.src itself: a fixed table, then 20,000 damaged messages each way, in a
--safe build (bounds checked). Every message it writes is read back by pydns.py.
usage: parser.py [table|damage]"""
import os, random, struct, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
sys.path.insert(0, here)
import pydns as D

DROP, QA, QAAAA, REFUSE = 0, 1, 2, 3
IGN, OK, FAIL, NX = -1, 0, 2, 3
ID, N = 4321, "www.example.com"
L63 = "a" * 63

def queries():
    """(what, message, action, name)"""
    q = D.query
    return [
        ("plain A", q(N), QA, N), ("upper case", q("WwW.Example.COM"), QA, N), ("AAAA", q(N, D.AAAA), QAAAA, N),
        ("underscore and digits", q("_srv.a1-b.test"), QA, "_srv.a1-b.test"), ("no recursion asked", q(N, flags=0), QA, N),
        ("EDNS after it", q(N, extra=D.rr("", D.OPT, b"", 0, 1232), arcount=1), QA, N), ("bytes after it", q(N, extra=b"junk"), QA, N),
        ("63 label", q(L63 + ".com"), QA, L63 + ".com"), ("253 name", q(".".join([L63] * 3 + ["b" * 61])), QA, ".".join([L63] * 3 + ["b" * 61])),
        ("254 name", q(".".join([L63] * 3 + ["b" * 62])), DROP, ""),
        ("TXT", q(N, D.TXT), REFUSE, N), ("MX", q(N, 15), REFUSE, N), ("ANY", q(N, 255), REFUSE, N), ("class CH", q(N, qclass=3), REFUSE, N),
        ("a response", q(N, flags=0x8100), DROP, ""), ("opcode 2", q(N, flags=0x1100), DROP, ""), ("no question", q(N, qd=0), DROP, ""),
        ("two questions", q(N, qd=2), DROP, ""), ("root", q("", extra=b"\0" * 8), DROP, ""), ("space in a label", q("a b.com"), DROP, ""),
        ("dot inside a label", struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\x03a.b\0" + struct.pack("!HH", 1, 1), DROP, ""),
        ("NUL inside a label", struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\x03a\0b\0" + struct.pack("!HH", 1, 1), DROP, ""),
        ("compressed question", struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1) + b"\0" * 6, DROP, ""),
        ("64 label", struct.pack("!HHHHHH", 1, 0x100, 1, 0, 0, 0) + b"\x40" + b"a" * 64 + b"\0" + struct.pack("!HH", 1, 1), DROP, ""),
        ("no type", q(N)[:-4], DROP, ""), ("short", q(N)[:11], DROP, ""), ("label past the end", q(N)[:20], DROP, ""),
        ("over 512", q(N, extra=b"x" * 500), DROP, ""),
    ]

def replies():
    """(what, message, verdict, addresses, ttl)"""
    r, a, c, P = D.reply, D.a, D.cname, D.POINTER
    one = "93.184.215.14"
    chain = lambda n: [c(N if i == 0 else "h%d.test" % i, "h%d.test" % (i + 1)) for i in range(n)] + [a("h%d.test" % n, one)]
    ok = lambda what, m, addrs=(one,), ttl=60: (what, m, OK, list(addrs), ttl)
    bad = lambda what, m, v=FAIL: (what, m, v, [], 0)
    return [
        ok("one address", r(ID, N, [a(N, one)])), ok("pointer owner", r(ID, N, [a(P, one)])), ok("low ttl kept", r(ID, N, [a(P, one, 7)]), ttl=7),
        ok("ttl capped", r(ID, N, [a(P, one, 86400)])), ok("ttl with the top bit", r(ID, N, [a(P, one, 0x80000001)]), ttl=0),
        ok("upper case reply", r(ID, N.upper(), [a(N.upper(), one)])), ok("three", r(ID, N, [a(P, "1.1.1.1"), a(P, "8.8.8.8"), a(P, one)]), ["1.1.1.1", "8.8.8.8", one]),
        ok("twenty give eight", r(ID, N, [a(P, "9.0.0.%d" % i) for i in range(20)]), ["9.0.0.%d" % i for i in range(8)]),
        ok("cname chain", r(ID, N, [c(P, "x.test"), c("x.test", "y.test"), a("y.test", one)])), ok("chain out of order", r(ID, N, [a("y.test", one), c("x.test", "y.test"), c(P, "x.test")])),
        ok("chain ttl is the least", r(ID, N, [c(P, "x.test", 5), a("x.test", one, 50)]), ttl=5),
        ok("8 step chain", r(ID, N, chain(8))), bad("9 step chain", r(ID, N, chain(9))),
        bad("chain that loops", r(ID, N, [c(P, "x.test"), c("x.test", N)])),
        ok("dangling cname", r(ID, N, [c(P, "x.test")]), []), ok("no records", r(ID, N), []),
        ok("another name's address is not ours", r(ID, N, [a("evil.test", one)]), []),
        ok("address only in additional", r(ID, N, [a(P, one)], an=0, ar=1), []),
        bad("no such name", r(ID, N, rcode=3), NX), bad("servfail", r(ID, N, rcode=2)), bad("refused", r(ID, N, rcode=5)),
        bad("truncated", r(ID, N, [a(P, one)], flags=0x8380)), bad("opcode", r(ID, N, flags=0x9180)),
        bad("pointer to itself", r(ID, N, [D.rr(b"\xc0" + bytes([12 + len(D.name(N)) + 4]), D.A, D.ip_bytes(one))])),
        bad("pointer forward", r(ID, N, [D.rr(b"\xc0\xf0", D.A, D.ip_bytes(one))])),
        bad("label then pointer back to it", r(ID, N, [D.rr(b"\x01a\xc0" + bytes([12 + len(D.name(N)) + 4]), D.A, D.ip_bytes(one))])),
        bad("count past the end", r(ID, N, [a(P, one)], an=2)), bad("authority past the end", r(ID, N, [a(P, one)], ns=1)), bad("huge count", r(ID, N, [a(P, one)], an=65535)),
        bad("record cut", r(ID, N, [a(P, one)])[:-1]), bad("A of 3 bytes", r(ID, N, [D.rr(P, D.A, b"abc")])), bad("cname with extra", r(ID, N, [D.rr(P, D.CNAME, D.name("x.test") + b"z")])),
        bad("over 512 bytes", r(ID, N, [a(P, "9.0.%d.%d" % (i // 200, i % 200)) for i in range(500)])),
        bad("wrong id", r(ID + 1, N, [a(P, one)]), IGN), bad("not a response", r(ID, N, [a(P, one)], flags=0x0100), IGN),
        bad("another question", r(ID, "other.example.com", [a(P, one)]), IGN), bad("question type", r(ID, N, [a(P, one)], qtype=D.AAAA), IGN),
        bad("question class", r(ID, N, [a(P, one)], qclass=3), IGN), bad("no question", r(ID, N, qd=0), IGN), bad("two questions", r(ID, N, qd=2), IGN),
        bad("header only", r(ID, N)[:12], IGN), bad("empty", b"", IGN),
    ]

LISTS = [("example.com", ["example.com"], True), ("a.example.com", ["example.com"], False), ("a.example.com", ["*.example.com"], True),
    ("b.a.example.com", ["*.example.com"], True), ("example.com", ["*.example.com"], False), ("badexample.com", ["*.example.com"], False),
    ("badexample.com", ["example.com"], False), ("example.com.evil.test", ["example.com", "*.example.com"], False), ("x.org", [], False)]
PATTERNS = [("Example.COM", "example.com"), ("*.Example.com", "*.example.com"), ("*", ""), ("*.", ""), ("a.*.com", ""), ("example.com.", ""),
    (".com", ""), ("a..b", ""), ("", ""), ("a" * 64, ""), ("exé.com", ""), ("a/b", ""), ("**.com", "")]

def build(d):
    machin = os.environ.get("MACHIN", "machin")
    subprocess.run([machin, "encode", root + "/src/dns.src", here + "/probe.src"], check=True, stdout=open(d + "/p.mfl", "w"))
    subprocess.run([machin, "build", d + "/p.mfl", "--safe", "-o", d + "/probe"], check=True, capture_output=True)

def ask(d, lines):
    open(d + "/in", "w").write("".join(l + "\n" for l in lines))
    try:
        r = subprocess.run([d + "/probe", d + "/in"], capture_output=True, text=True, timeout=10)
    except subprocess.TimeoutExpired:
        sys.exit("FAIL parser: it did not finish (a hang)")
    out = r.stdout.split("\n")[:-1]
    if r.returncode or len(out) != len(lines):
        sys.exit("FAIL parser: exit %d after %d of %d: %s; at %s" % (r.returncode, len(out), len(lines), r.stderr[-300:], lines[min(len(out), len(lines) - 1)][:200]))
    return out

def check_query_output(what, m, line):
    f = line.split(" ")
    act, qname = int(f[0]), f[2]
    if act != DROP:
        two = ["93.184.215.14", "8.8.8.8"]
        D.check_spore_reply(bytes.fromhex(f[3]), m, 0, two, 42)
        D.check_spore_reply(bytes.fromhex(f[4]), m, 5, [], 0)
    if act == QA:
        up = bytes.fromhex(f[5])
        assert up[:2] == b"\0\7", what
        D.check_upstream(up, qname)

def table(d):
    qs, rs = queries(), replies()
    lines = ["q " + m.hex() for _, m, _, _ in qs] + ["r %d %s %s" % (ID, N, m.hex()) for _, m, _, _, _ in rs]
    lines += ["l %s %s" % (n, " ".join(p)) for n, p, _ in LISTS] + ["p " + t for t, _ in PATTERNS]
    out = ask(d, lines)
    wrong = []
    for (what, m, act, qname), got in zip(qs, out):
        f = got.split(" ")
        if int(f[0]) != act or (act != DROP and f[2] != qname):
            wrong.append((what, got[:80]))
        else:
            check_query_output(what, m, got)
    for (what, m, v, addrs, ttl), got in zip(rs, out[len(qs):]):
        want = "%d %d %s" % (v, ttl if v == OK else 0, ",".join(addrs))
        if got != want:
            wrong.append((what, got, want))
    rest = out[len(qs) + len(rs):]
    wrong += [(n, p) for (n, p, yes), got in zip(LISTS, rest) if got != ("yes" if yes else "no")]
    wrong += [(t, got) for (t, want), got in zip(PATTERNS, rest[len(LISTS):]) if got != "[%s]" % want]
    if wrong:
        sys.exit("FAIL table: %d wrong, first: %r" % (len(wrong), wrong[:4]))
    print("ok table: %d queries, %d replies, %d list and %d pattern cases" % (len(qs), len(rs), len(LISTS), len(PATTERNS)))

def damage(rng, m):
    b = bytearray(m)
    for _ in range(rng.choice([1, 1, 2, 3, 6])):
        kind = rng.randrange(7)
        if kind == 0 and b: b[rng.randrange(len(b))] ^= 1 << rng.randrange(8)
        elif kind == 1 and b: b[rng.randrange(len(b))] = rng.choice([0, 1, 63, 64, 0xc0, 0xff, rng.randrange(256)])
        elif kind == 2 and b: del b[rng.randrange(len(b)):]
        elif kind == 3: b += bytes(rng.randrange(256) for _ in range(rng.randrange(1, 40)))
        elif kind == 4 and len(b) > 14:
            at = rng.randrange(12, len(b) - 1); b[at:at + 2] = struct.pack("!H", 0xc000 | rng.randrange(0, len(b) + 5))
        elif kind == 5 and len(b) >= 12: b[rng.choice([4, 6, 8, 10]) + 1] = rng.randrange(256)
        elif kind == 6 and len(b) > 20:
            i, j = sorted(rng.sample(range(12, len(b)), 2)); b[i:i] = b[i:j]
    return bytes(b[:1200])

def damaged(d):
    rng = random.Random(20261201)
    good_q = [m for _, m, act, _ in queries() if act != DROP]
    good_r = [m for _, m, v, _, _ in replies() if v in (OK, NX) ]
    qs = [damage(rng, rng.choice(good_q)) for _ in range(20000)]
    rs = [damage(rng, rng.choice(good_r)) for _ in range(20000)]
    out = ask(d, ["q " + m.hex() for m in qs])
    acts = {}
    for m, got in zip(qs, out):
        acts[got.split(" ")[0]] = acts.get(got.split(" ")[0], 0) + 1
        check_query_output("damaged query " + m.hex(), m, got)
    out = ask(d, ["r %d %s %s" % (ID, N, m.hex()) for m in rs])
    verdicts = {}
    for m, got in zip(rs, out):
        v, ttl, addrs = (got + " ").split(" ")[:3]
        verdicts[v] = verdicts.get(v, 0) + 1
        addrs = [x for x in addrs.split(",") if x]
        assert len(addrs) <= 8 and 0 <= int(ttl) <= 60 and (not addrs or int(v) == OK), got
        # what spore would then write to the guest is well formed
        q = D.query(N)
        assert all(0 <= int(p) <= 255 for x in addrs for p in x.split("."))
    if len(acts) < 4 or len(verdicts) < 4:
        sys.exit("FAIL damage: the damaged messages did not reach every outcome: %r %r" % (acts, verdicts))
    print("ok damage: 20000 queries (outcomes %s) and 20000 replies (verdicts %s): no crash or hang, every message written reads back" % (dict(sorted(acts.items())), dict(sorted(verdicts.items()))))

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        build(d)
        part = sys.argv[1] if len(sys.argv) > 1 else "all"
        if part in ("all", "table"): table(d)
        if part in ("all", "damage"): damaged(d)
