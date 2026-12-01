"""DNS messages in Python, written apart from src/dns.src (same author), from
RFC 1035. Used by the tests to build queries and replies and to read what spore
wrote."""
import struct

A, NS, CNAME, TXT, AAAA, OPT = 1, 2, 5, 16, 28, 41

def name(n):
    if n == "":
        return b"\0"
    return b"".join(bytes([len(l)]) + l.encode("latin-1") for l in n.split(".")) + b"\0"

def query(qname, qtype=A, qid=0x1234, flags=0x0100, qclass=1, extra=b"", qd=1, arcount=0):
    return struct.pack("!HHHHHH", qid, flags, qd, 0, 0, arcount) + name(qname) + struct.pack("!HH", qtype, qclass) + extra

def ip_bytes(a):
    return bytes(int(x) for x in a.split("."))

def rr(owner, rtype, data, ttl=300, rclass=1):
    """owner: a name, or raw bytes (for pointers)"""
    o = owner if isinstance(owner, bytes) else name(owner)
    return o + struct.pack("!HHIH", rtype, rclass, ttl, len(data)) + data

def a(owner, addr, ttl=300):
    return rr(owner, A, ip_bytes(addr), ttl)

def cname(owner, target, ttl=300):
    return rr(owner, CNAME, name(target), ttl)

def reply(qid, qname, answers=(), rcode=0, flags=0x8180, qtype=A, qclass=1, an=None, ns=0, ar=0, qd=1):
    body = b"".join(answers)
    return struct.pack("!HHHHHH", qid, flags | rcode, qd, len(answers) if an is None else an, ns, ar) + name(qname) + struct.pack("!HH", qtype, qclass) + body

POINTER = b"\xc0\x0c"       # to the name in the question

def read_name(m, off, depth=0):
    labels = []
    while True:
        n = m[off]
        if n == 0:
            return ".".join(labels), off + 1
        if n & 0xc0:
            assert n & 0xc0 == 0xc0 and depth < 20, "bad pointer"
            rest, _ = read_name(m, struct.unpack("!H", m[off:off + 2])[0] & 0x3fff, depth + 1)
            return ".".join(labels + ([rest] if rest else [])), off + 2
        assert off + 1 + n <= len(m), "label past the end"
        labels.append(m[off + 1:off + 1 + n].decode("latin-1"))
        off += 1 + n

def check_spore_reply(m, guest_query, rcode, addrs, ttl):
    """m must be spore's reply to guest_query saying exactly this; asserts"""
    assert 12 <= len(m) <= 512, "length %d" % len(m)
    qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", m[:12])
    gid, gflags = struct.unpack("!HH", guest_query[:4])
    assert qid == gid and flags == 0x8000 | (gflags & 0x0100) | 0x0080 | rcode, "id or flags %04x %04x" % (qid, flags)
    assert (qd, ns, ar) == (1, 0, 0) and an == len(addrs), "counts %r" % ((qd, an, ns, ar),)
    _, end = read_name(guest_query, 12)
    end += 4
    assert m[12:end] == guest_query[12:end], "question differs"
    at = end
    got = []
    for _ in range(an):
        assert m[at:at + 2] == POINTER, "owner is not the question"
        rtype, rclass, life, size = struct.unpack("!HHIH", m[at + 2:at + 12])
        assert (rtype, rclass, life, size) == (A, 1, ttl, 4), "record %r" % ((rtype, rclass, life, size),)
        got.append(".".join(str(b) for b in m[at + 12:at + 16]))
        at += 16
    assert at == len(m) and got == list(addrs), "addresses %r, want %r" % (got, addrs)

def check_upstream(m, qname):
    """spore's own query: nothing but this name"""
    assert len(m) >= 12, "short"
    assert m[2:12] == struct.pack("!HHHHH", 0x0100, 1, 0, 0, 0), "header %s" % m[2:12].hex()
    assert m[12:] == name(qname) + struct.pack("!HH", A, 1), "question or extra bytes: %s" % m[12:].hex()
