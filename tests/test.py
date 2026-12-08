#!/usr/bin/env python3
"""The network card and protocols with a small guest (no Linux). Replies to
valid frames are compared with netpeer.py, written separately from the RFCs.
usage: test.py [builddir] [frames|device|flood|cycles]. The first failure stops.
(Two groups of cases, so that each fits the time limit.)"""
import json, os, re, struct, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import netpeer
from netpeer import checksum, pseudo

b = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build")
group = sys.argv[2] if len(sys.argv) > 2 else "frames"
tmp = tempfile.TemporaryDirectory()
count = 0
RAM = 64 * 1048576
RXD, RXA, RXU, TXD, TXA, TXU = 0x200000, 0x201000, 0x202000, 0x205000, 0x206000, 0x207000
TXBUF, RXBUF = 0x210000, 0x280000
NEXT, WRITE, INDIRECT = 1, 2, 4
GMAC, SMAC = bytes.fromhex("525400123456"), netpeer.MY_MAC
GIP, SIP = netpeer.GUEST_IP, netpeer.MY_IP

# ---- frames --------------------------------------------------------------
def eth(kind, body, dst=SMAC, src=GMAC):
    return dst + src + struct.pack("!H", kind) + body

def arp(target=SIP, sender=GIP, mac=GMAC, op=1, hln=6, pln=4, dst=b"\xff" * 6, src=GMAC):
    return eth(0x0806, struct.pack("!HHBBH", 1, 0x800, hln, pln, op) + mac + sender + b"\0" * 6 + target, dst, src)

def ip(proto, data, src=GIP, dst=SIP, vihl=0x45, total=None, frag=0x4000, bad_sum=False, options=b"", mac=SMAC, smac=GMAC):
    n = 20 + len(options) + len(data) if total is None else total
    h = struct.pack("!BBHHHBBH4s4s", vihl, 0, n, 7, frag, 64, proto, 0, src, dst) + options
    c = checksum(h) ^ (0x1111 if bad_sum else 0)
    return eth(0x0800, h[:10] + struct.pack("!H", c) + h[12:] + data, mac, smac)

def icmp(payload=b"abcdefgh", kind=8, code=0, bad_sum=False, cut=None, **kw):
    m = struct.pack("!BBHHH", kind, code, 0, 99, 1) + payload
    c = checksum(m) ^ (0x1111 if bad_sum else 0)
    m = m[:2] + struct.pack("!H", c) + m[4:]
    return ip(1, m if cut is None else m[:cut], **kw)

def udp(payload=b"hello", sport=4000, dport=7, length=None, bad_sum=False, zero_sum=False, **kw):
    n = 8 + len(payload) if length is None else length
    u = struct.pack("!HHHH", sport, dport, n, 0) + payload
    c = checksum(pseudo(kw.get("src", GIP), kw.get("dst", SIP), 17, n) + u) or 0xFFFF
    c = 0 if zero_sum else c ^ (0x1111 if bad_sum else 0)
    return ip(17, u[:6] + struct.pack("!H", c) + u[8:], **kw)

def tcp(flags=2, data=b"", off=0x50, bad_sum=False, seq=1000, ack=0, cut=None, **kw):
    t = struct.pack("!HHIIBBHHH", 5000, 80, seq, ack, off, flags, 1024, 0, 0) + data
    c = checksum(pseudo(GIP, SIP, 6, len(t)) + t) ^ (0x1111 if bad_sum else 0)
    t = t[:16] + struct.pack("!H", c) + t[18:]
    return ip(6, t if cut is None else t[:cut], **kw)

PROBE = icmp(b"probe-after")

# ---- guest programs ------------------------------------------------------
class Prog:
    def __init__(self):
        self.ops, self.txn, self.num = [], 0, 8
    def op(self, code, a=0, bb=0, c=0):
        self.ops.append(struct.pack("<IIII", code, a & 0xFFFFFFFF, bb & 0xFFFFFFFF, c & 0xFFFFFFFF))
        return self
    def w32(self, a, v): return self.op(1, a, v)
    def reg(self, off, v, width=4): return self.op(2, off, width, v)
    def read(self, off, width=4): return self.op(3, off, width)
    def dump(self, a, n): return self.op(4, a, n)
    def wait16(self, a, v): return self.op(5, a, v)
    def irq_wait(self, n): return self.op(7, n)
    def hang(self): return self.op(8)
    def flood(self, n): return self.op(9, n)
    def mem(self, a, data):
        data = data + b"\0" * (-len(data) % 4)
        for i in range(0, len(data), 4):
            self.w32(a + i, struct.unpack("<I", data[i:i + 4])[0])
        return self
    def queue(self, q, num, desc, avail, used):
        self.reg(0x30, q).reg(0x38, num)
        for off, v in ((0x80, desc), (0x90, avail), (0xA0, used)):
            self.reg(off, v).reg(off + 4, v >> 32)
        return self.reg(0x44, 1)
    def init(self, num=8, features=1 << 5, ok=True, rx=(RXD, RXA, RXU), tx=(TXD, TXA, TXU)):
        self.num, self.txn = num, 0
        for a in (RXA, RXU, TXA, TXU):
            self.w32(a, 0)
        self.reg(0x70, 0).reg(0x70, 1).reg(0x70, 3)
        self.reg(0x24, 0).reg(0x20, features).reg(0x24, 1).reg(0x20, 1).reg(0x70, 11)
        self.queue(0, num, *rx).queue(1, num, *tx)
        return self.reg(0x70, 15) if ok else self
    def desc(self, table, i, addr, length, flags, nxt=0):
        d = table + 16 * i
        return self.w32(d, addr).w32(d + 4, addr >> 32).w32(d + 8, length).w32(d + 12, (flags & 0xFFFF) | (nxt << 16))
    def ring(self, avail, heads):
        """publish heads (the whole history); the ring keeps the last num"""
        slots = [0] * self.num
        for k in range(max(0, len(heads) - self.num), len(heads)):
            slots[k % self.num] = heads[k]
        for j in range(0, self.num, 2):
            self.w32(avail + 4 + 2 * j, slots[j] | (slots[j + 1] << 16))
        return self.w32(avail, (len(heads) & 0xFFFF) << 16)
    def post_rx(self, n, size=1526, notify=True):
        for i in range(n):
            self.desc(RXD, i, RXBUF + i * 0x800, size, WRITE)
        self.ring(RXA, list(range(n)))
        return self.reg(0x50, 0) if notify else self
    def send(self, frame, wait=True):
        k = self.txn % self.num
        at = TXBUF + k * 0x800
        self.mem(at, b"\0" * 12 + frame).desc(TXD, k, at, 12 + len(frame), 0)
        self.txn += 1
        self.ring(TXA, [i % self.num for i in range(self.txn)]).reg(0x50, 1)
        return self.wait16(TXU + 2, self.txn) if wait else self
    def entry(self, i, n):
        """print the i-th used entry and its buffer, without waiting"""
        return self.dump(RXU + 4 + 8 * (i % self.num), 8).dump(RXBUF + (i % self.num) * 0x800, 12 + n)
    def got(self, i, n):
        """wait for the i-th received frame (0-based), print used entry and bytes"""
        return self.wait16(RXU + 2, i + 1).dump(RXU + 4 + 8 * (i % self.num), 8).dump(RXBUF + (i % self.num) * 0x800, 12 + n)
    def blob(self):
        return b"".join(self.ops) + struct.pack("<IIII", 0, 0, 0, 0)

def received(i, num, frame):
    return [struct.pack("<II", i % num, 12 + len(frame)).hex(), (b"\0" * 10 + b"\1\0" + frame).hex()]

def tmpfile(name, data):
    p = os.path.join(tmp.name, name)
    open(p, "wb").write(data)
    return p

def fail(name, why, j=None, out=""):
    sys.exit("FAIL %s: %s %s %r" % (name, why, json.dumps(j)[:700] if j else "", out[-300:]))

def run(name, prog, extra=["--net", "on"], cap=7, timeout_ms=3000, wrap=[]):
    rep = os.path.join(tmp.name, "report.json")
    if os.path.exists(rep):
        os.remove(rep)
    argv = wrap + [b + "/spore", b + "/guests/prog.img", "--report", rep, "--ram-mib", "64", "--initrd", tmpfile("prog", prog.blob()),
                   "--expect-file", tmpfile("expect", b"PASS\n"), "--timeout-ms", str(timeout_ms)] + extra
    # the host-egress flags need --isolate off (the command line refuses them otherwise)
    if any(a in ("--tcp-allow", "--net-public", "--dns") for a in extra) and "--isolate" not in extra:
        argv += ["--isolate", "off"]
    try:
        r = subprocess.run(argv, stdin=subprocess.PIPE, capture_output=True, timeout=cap)
    except subprocess.TimeoutExpired:
        sys.exit("FAIL %s: still running after %d s" % (name, cap))
    try:
        return r.returncode, json.load(open(rep)), r.stdout.decode("latin-1")
    except (OSError, ValueError):
        sys.exit("FAIL %s: exit %d, no report %r" % (name, r.returncode, r.stderr[-400:]))

def check(name, prog, lines=None, status="ok", detail=None, report={}, **kw):
    global count
    code, j, out = run(name, prog, **kw)
    if j["status"] != status or (code == 0) != (status == "ok"):
        fail(name, "status %s exit %d, want %s" % (j["status"], code, status), j, out)
    if detail and detail not in j["detail"]:
        fail(name, "detail lacks %r" % detail, j, out)
    if lines is not None:
        got = out.split()
        if got != lines + ["PASS"]:
            i = next((k for k in range(min(len(got), len(lines))) if got[k] != lines[k]), min(len(got), len(lines)))
            fail(name, "guest output differs at item %d: got %r want %r" % (i, (got[i:i + 1] or [""])[0][:200], (lines[i:i + 1] or [""])[0][:200]), j)
    for k, v in report.items():
        if not (v(j[k]) if callable(v) else j[k] == v):
            fail(name, "%s = %r" % (k, j[k]), j)
    count += 1
    return j, out

def replies(name, frame, want=None, **kw):
    """the reply must be exactly what the separate Python peer sends"""
    want = netpeer.answer(frame) if want is None else want
    assert want, name
    check(name, Prog().init().post_rx(2).send(frame).got(0, len(want)), received(0, 8, want),
          report=dict(net_from_guest=1, net_to_guest=1, net_drops=""), **kw)

def dropped(name, frame, why):
    """no reply: the next thing received is the answer to a later good frame"""
    good = netpeer.answer(PROBE)
    check(name, Prog().init().post_rx(2).send(frame).send(PROBE).got(0, len(good)), received(0, 8, good),
          report=dict(net_from_guest=2, net_to_guest=1, net_drops=why + ":1"))

def broken(name, prog, words):
    check(name, prog, status="bad_device_use", detail=words)

if group == "frames":
    # without --tcp-allow, nothing asks the host's network for anything (spore
    # imports socket functions for allowed connections, so a trace is the check)
    trace = os.path.join(tmp.name, "strace")
    calls = "socket,socketpair,connect,bind,listen,accept,accept4,sendto,sendmsg,sendmmsg,recvfrom,recvmsg,recvmmsg"
    frame = tcp(flags=2, dst=bytes([192, 0, 2, 1]))
    other = udp(b"not the echo port", dport=9)
    first = netpeer.answer(other)
    # (the SYN is dropped; the datagram and the ping are answered)
    code, j, out = run("no-network-calls", Prog().init().post_rx(3).send(frame).send(other).send(PROBE).got(0, len(first)).got(1, len(netpeer.answer(PROBE))),
                       wrap=["strace", "-f", "-o", trace, "-e", "trace=" + calls + ",clone,clone3,openat"], cap=20, timeout_ms=15000)
    lines = open(trace).read().splitlines()
    used = [l for l in lines if re.search(r"\b(%s)\(" % calls.replace(",", "|"), l)]
    if code != 0 or not any("openat(" in l and "/dev/kvm" in l for l in lines) or used or any("/dev/net" in l for l in lines):
        fail("no-network-calls", "exit %d, network calls %r" % (code, used[:3]), j)
    count += 1
    bridge = "".join(open(os.path.join(here, p)).read() for p in ("../bridge.h", "../bridge/disk.h", "../bridge/linux.h", "../bridge/smp.h", "../bridge/boot.h", "../bridge/core.h"))
    if re.search(r"\b(socket|connect|sendto|sendmsg|bind)\s*\(|/dev/net|sys/socket", bridge):
        fail("no-network-in-bridge", "the C bridge mentions networking")
    count += 1

    check("identity", Prog().read(0).read(4).read(8).reg(0x14, 0).read(0x10).reg(0x14, 1).read(0x10).reg(0x30, 0).read(0x34).reg(0x30, 1).read(0x34).reg(0x30, 2).read(0x34).read(0x100).read(0x104, 2),
          ["74726976", "00000002", "00000001", "00000020", "00000001", "00000100", "00000100", "00000000", "12005452", "00005634"])
    check("driver-comes-up", Prog().init().read(0x70), ["0000000f"])
    check("unoffered-feature-refused", Prog().init(features=(1 << 5) | 1, ok=False).read(0x70), ["00000003"])

    # valid frames: byte for byte what the separate Python peer answers
    replies("arp", arp())
    replies("arp-unicast-padded", arp(dst=SMAC) + b"\0" * 18)
    for n in (0, 1, 56, 1471, 1472):
        replies("ping-%d" % n, icmp(bytes(i % 251 + 1 for i in range(n))))
    replies("ping-padded-frame", icmp(b"ab") + b"\xee" * 16)
    for n in (0, 1, 2, 511, 1472):
        replies("udp-echo-%d" % n, udp(bytes((i * 7 + 5) % 256 for i in range(n))))
    replies("udp-no-checksum", udp(b"zero sum", zero_sum=True))
    for k in range(65536):                       # a reply whose sum comes out zero
        f = udp(struct.pack("!H", k))
        u = struct.pack("!HHHH", 7, 4000, 10, 0) + struct.pack("!H", k)
        if checksum(pseudo(SIP, GIP, 17, 10) + u) == 0:
            break
    replies("udp-checksum-zero-sent-as-ffff", f)
    replies("udp-closed-port-unreachable", udp(b"anyone there", dport=9))
    replies("tcp-syn-gets-reset", tcp(flags=2))
    replies("tcp-ack-gets-reset", tcp(flags=16, ack=0x01020304))
    replies("tcp-syn-fin-data-reset", tcp(flags=3, data=b"abc", seq=0xFFFFFFFE))

    # malformed or foreign frames: no reply, and the reason counted
    dropped("runt", b"\x52" * 13, "runt")
    dropped("empty-frame", b"", "runt")
    dropped("oversize", icmp(bytes(1473)), "oversize")
    dropped("wrong-ethertype", eth(0x1234, b"x" * 40), "other_ethertype")
    dropped("ipv6", eth(0x86DD, b"\x60" + b"\0" * 47, dst=bytes.fromhex("333300000001")), "ipv6")
    dropped("not-our-mac", icmp(mac=bytes.fromhex("525400000099")), "not_our_mac")
    dropped("ip-broadcast", icmp(mac=b"\xff" * 6), "not_our_mac")
    dropped("spoofed-source-mac", icmp(smac=bytes.fromhex("525400999999")), "spoofed_mac")
    dropped("arp-short", arp()[:41], "bad_arp")
    dropped("arp-bad-hardware-size", arp(hln=8), "bad_arp")
    dropped("arp-bad-protocol-size", arp(pln=16), "bad_arp")
    dropped("arp-reply-op", arp(op=2), "bad_arp")
    dropped("arp-for-another-address", arp(target=bytes([10, 77, 0, 9])), "arp_other_address")
    dropped("arp-for-the-guest-itself", arp(target=GIP), "arp_other_address")
    dropped("arp-spoofed-sender", arp(sender=bytes([10, 77, 0, 5])), "spoofed_source")
    dropped("arp-spoofed-sender-mac", arp(mac=bytes.fromhex("525400999999")), "spoofed_source")
    dropped("ip-too-short", eth(0x0800, b"\x45" + b"\0" * 18), "ip_bad_header")
    dropped("ip-version-6", icmp(vihl=0x65), "ip_bad_header")
    dropped("ip-header-length-4", icmp(vihl=0x44), "ip_bad_header")
    dropped("ip-options", icmp(vihl=0x46, options=b"\1\1\1\1"), "ip_options")
    dropped("ip-total-past-frame", icmp(total=200), "ip_bad_length")
    dropped("ip-total-huge", icmp(total=65535), "ip_bad_length")
    dropped("ip-total-below-header", icmp(total=19), "ip_bad_length")
    dropped("ip-bad-checksum", ip(1, PROBE[34:], bad_sum=True), "ip_bad_checksum")
    dropped("ip-more-fragments", icmp(frag=0x2000), "ip_fragment")
    dropped("ip-fragment-offset", icmp(frag=0x0001), "ip_fragment")
    dropped("other-destination", icmp(dst=bytes([8, 8, 8, 8])), "other_destination")
    dropped("udp-to-other-destination", udp(dst=bytes([192, 168, 1, 1])), "other_destination")
    dropped("spoofed-source-ip", icmp(src=bytes([10, 77, 0, 3])), "spoofed_source")
    dropped("other-ip-protocol", ip(47, b"x" * 16), "other_protocol")
    dropped("icmp-bad-checksum", icmp(bad_sum=True), "icmp_bad")
    dropped("icmp-too-short", icmp(cut=7), "icmp_bad")
    dropped("icmp-not-echo", icmp(kind=13), "icmp_not_echo")
    dropped("icmp-echo-reply", icmp(kind=0), "icmp_not_echo")
    dropped("icmp-echo-bad-code", icmp(code=1), "icmp_not_echo")
    dropped("udp-length-past-data", udp(length=100), "udp_bad_length")
    dropped("udp-length-short", udp(length=7), "udp_bad_length")
    dropped("udp-length-less-than-data", udp(b"0123456789", length=12), "udp_bad_length")
    dropped("udp-header-cut", ip(17, b"\0\7\0\7\0\x08"), "udp_bad_length")
    dropped("udp-bad-checksum", udp(bad_sum=True), "udp_bad_checksum")
    dropped("tcp-bad-checksum", tcp(bad_sum=True), "tcp_bad")
    dropped("tcp-cut", tcp(cut=19), "tcp_bad")
    dropped("tcp-header-length-past-data", tcp(off=0xF0), "tcp_bad")
    dropped("tcp-header-length-short", tcp(off=0x40), "tcp_bad")
    dropped("tcp-reset-ignored", tcp(flags=4), "tcp_reset_ignored")

elif group == "device":
    # buffers split at odd places, both directions
    want = netpeer.answer(icmp(bytes(range(100))))
    f = b"\0" * 12 + icmp(bytes(range(100)))
    p = Prog().init()
    p.desc(RXD, 0, RXBUF, 5, WRITE | NEXT, 1).desc(RXD, 1, RXBUF + 5, 20, WRITE | NEXT, 2).desc(RXD, 2, RXBUF + 25, 1501, WRITE).ring(RXA, [0]).reg(0x50, 0)
    p.mem(TXBUF, f).desc(TXD, 0, TXBUF, 7, NEXT, 1).desc(TXD, 1, TXBUF + 7, 13, NEXT, 2).desc(TXD, 2, TXBUF + 20, len(f) - 20, 0).ring(TXA, [0]).reg(0x50, 1)
    p.wait16(RXU + 2, 1).dump(RXU + 4, 8).dump(RXBUF, 12 + len(want)).dump(TXU, 12)
    check("split-buffers", p, received(0, 8, want) + [struct.pack("<HHII", 0, 1, 0, 0).hex()])

    # rings wrap
    p, lines = Prog().init(num=4), []
    for i in range(11):
        fr = icmp(b"round-%02d" % i)
        w = netpeer.answer(fr)
        slot = i % 4
        p.desc(RXD, slot, RXBUF + slot * 0x800, 1526, WRITE).ring(RXA, [k % 4 for k in range(i + 1)]).reg(0x50, 0)
        p.send(fr).got(i, len(w))
        lines += received(i, 4, w)
    check("rings-wrap", p, lines, report=dict(net_from_guest=11, net_to_guest=11))

    # a reply waits until buffers are posted
    w = netpeer.answer(PROBE)
    check("reply-waits-for-a-buffer", Prog().init().send(PROBE).dump(RXU + 2, 2).post_rx(1).got(0, len(w)), ["0000"] + received(0, 8, w))
    p = Prog().init(num=8)
    for i in range(100):
        p.send(icmp(b"fill-%03d" % i))
    p.post_rx(8).wait16(RXU + 2, 8)          # all eight arrive at once
    lines = []
    for i in range(8):
        w = netpeer.answer(icmp(b"fill-%03d" % i))
        p.entry(i, len(w))
        lines += received(i, 8, w)
    check("reply-queue-is-bounded-and-ordered", p, lines, report=dict(net_queue_peak=64, net_to_guest=8, net_drops="reply_queue_full:36"), timeout_ms=5000)

    p = Prog().init().send(icmp(b"before-reset")).reg(0x70, 0).read(0x70).init().post_rx(2)
    w = netpeer.answer(icmp(b"after-reset"))
    check("reset-drops-waiting-replies", p.send(icmp(b"after-reset")).got(0, len(w)), ["00000000"] + received(0, 8, w), report=dict(net_to_guest=1))
    check("interrupt-and-acknowledge", Prog().init().post_rx(4).send(PROBE, wait=False).irq_wait(1).read(0x60).send(PROBE, wait=False).irq_wait(2),
          ["00000000"], report=dict(net_irqs=2))
    check("receive-interrupt", Prog().init().send(PROBE).read(0x60).reg(0x64, 1).post_rx(1, notify=False).reg(0x50, 0).irq_wait(1), ["00000001"],
          report=dict(net_to_guest=1, net_irqs=2))
    check("wrong-register-use", Prog().read(0, 1).read(2).reg(0x70, 1, 1).reg(0x70, 1, 2).reg(0x100, 7).reg(0x1F0, 1).read(0x70),
          ["00000000", "00000000", "00000000"], report=dict(net_bad_access=lambda n: n >= 6))

    # broken queues, on both
    def tx_chain(name, parts, words):
        p = Prog().init()
        for i, (addr, length, flags, nxt) in enumerate(parts):
            p.desc(TXD, i, addr, length, flags, nxt)
        broken(name, p.ring(TXA, [0]).reg(0x50, 1), words)
    tx_chain("tx-buffer-outside-ram", [(RAM, 100, 0, 0)], "outside memory")
    tx_chain("tx-buffer-crosses-end", [(RAM - 10, 100, 0, 0)], "outside memory")
    tx_chain("tx-address-high-bit", [(0xFFFFFFFFFFFFF000, 100, 0, 0)], "outside memory")
    tx_chain("tx-length-huge", [(TXBUF, 0xFFFFFFFF, 0, 0)], "outside memory")
    tx_chain("tx-descriptor-loop", [(TXBUF, 30, NEXT, 1), (TXBUF, 30, NEXT, 0)], "loop")
    tx_chain("tx-next-outside-table", [(TXBUF, 30, NEXT, 8)], "outside the table")
    tx_chain("tx-indirect", [(TXBUF, 30, INDIRECT, 0)], "indirect")
    tx_chain("tx-writable-buffer", [(TXBUF, 60, WRITE, 0)], "device-writable")
    tx_chain("tx-shorter-than-header", [(TXBUF, 11, 0, 0)], "shorter than the packet header")
    broken("tx-head-outside-table", Prog().init().ring(TXA, [200]).reg(0x50, 1), "outside the table")
    broken("tx-index-jumps", Prog().init().w32(TXA, 100 << 16).reg(0x50, 1), "jumped by 100")
    def rx_chain(name, parts, words):
        p = Prog().init()
        for i, (addr, length, flags, nxt) in enumerate(parts):
            p.desc(RXD, i, addr, length, flags, nxt)
        broken(name, p.ring(RXA, [0]).send(PROBE, wait=False), words)
    rx_chain("rx-buffer-too-small", [(RXBUF, 40, WRITE, 0)], "receive buffer too small")
    rx_chain("rx-buffer-one-byte-short", [(RXBUF, 12 + len(netpeer.answer(PROBE)) - 1, WRITE, 0)], "receive buffer too small")
    rx_chain("rx-buffer-readable", [(RXBUF, 1526, 0, 0)], "device-readable")
    rx_chain("rx-buffer-outside-ram", [(RAM - 20, 1526, WRITE, 0)], "outside memory")
    rx_chain("rx-descriptor-loop", [(RXBUF, 10, WRITE | NEXT, 0)], "loop")
    broken("rx-index-jumps", Prog().init().w32(RXA, 100 << 16).reg(0x50, 0), "jumped by 100")
    for name, num in (("queue-size-zero", 0), ("queue-size-not-power-of-two", 6), ("queue-size-too-big", 512)):
        broken(name, Prog().init().reg(0x30, 1).reg(0x44, 0).reg(0x38, num).reg(0x44, 1), "bad queue size")
    broken("rx-table-outside-ram", Prog().init(rx=(RAM, RXA, RXU)), "descriptor table")
    broken("tx-avail-crosses-end", Prog().init(tx=(TXD, RAM - 8, TXU)), "available ring")
    broken("tx-used-above-4gib", Prog().init(tx=(TXD, TXA, (1 << 32) + TXU)), "used ring")
    broken("notify-before-driver-ok", Prog().init(ok=False).reg(0x50, 1), "before the driver")
    broken("notify-before-anything", Prog().reg(0x50, 0), "before the driver")
    broken("notify-after-reset", Prog().init().reg(0x70, 0).reg(0x50, 1), "before the driver")

    check("past-the-network-window", Prog().w32(0xd0002000, 1), status="bad_memory", detail="at %d" % 0xd0002000)
    check("disk-window-without-a-disk", Prog().w32(0xd0000000, 1), status="bad_memory", detail="at %d" % 0xd0000000)
    check("network-window-without-a-card", Prog().read(0), status="bad_memory", detail="at %d" % 0xd0001000, extra=[])
    disk = tmpfile("disk", bytes(1048576))
    check("both-devices", Prog().read(8).read(0xfffff008), ["00000001", "00000002"], extra=["--net", "on", "--disk", disk])
    check("net-option-takes-on", Prog(), status="usage", extra=["--net", "yes"])

    # the capture holds exactly the frames, both ways
    cap = tmp.name + "/cap.pcap"
    w = netpeer.answer(PROBE)
    check("capture", Prog().init().post_rx(2).send(PROBE).got(0, len(w)), received(0, 8, w), extra=["--net", "on", "--pcap", cap])
    data = open(cap, "rb").read()
    frames, at = [], 24
    while at < len(data):
        n = struct.unpack_from("<I", data, at + 8)[0]
        frames.append(data[at + 16:at + 16 + n])
        at += 16 + n
    if data[:4] != struct.pack("<I", 0xA1B2C3D4) or frames != [PROBE, w]:
        fail("capture", "pcap holds %d frames" % len(frames))
elif group == "flood":
    # 100,000 frames and nowhere to put a single reply
    p = Prog().init().send(arp()).flood(99999).dump(TXA + 2, 2)
    j, _ = check("flood", p, [struct.pack("<H", 100000 & 0xFFFF).hex()], timeout_ms=20000, cap=24,
                 report=dict(net_from_guest=100000, net_to_guest=0, net_queue_peak=64, net_drops="reply_queue_full:99936", run_growth_kib=lambda k: k < 65536))
    print("flood: address space grew %d KiB while serving 100000 frames" % j["run_growth_kib"])
else:
    w = netpeer.answer(PROBE)
    p = Prog().init().post_rx(2).send(PROBE).got(0, len(w))
    code, j, out = run("cycles", p, ["--net", "on", "--repeat", "200"], cap=24)
    if code != 0 or j["runs"] != 200 or j["fd_growth"] or j["kvm_maps"] or j["thread_growth"] or j["lock_growth"] or j["vm_growth_kib"] >= 65536:
        fail("cycles", "exit %d" % code, j)
    count += 1
print("ok: %d cases" % count)
