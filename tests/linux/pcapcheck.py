"""Check a capture without trusting the MFL code. Every frame from the
supervisor is examined field by field, must directly follow the guest frame it
answers, and must be byte for byte what the separate Python peer would send."""
import struct, subprocess
import netpeer
from netpeer import checksum, pseudo

GMAC = bytes.fromhex("525400123456")

def read(path):
    data = open(path, "rb").read()
    assert data[:4] == struct.pack("<I", 0xA1B2C3D4), "not a pcap file"
    frames, at = [], 24
    while at < len(data):
        n, real = struct.unpack_from("<II", data, at + 8)
        assert n == real and at + 16 + n <= len(data), "bad record"
        frames.append(data[at + 16:at + 16 + n])
        at += 16 + n
    return frames

def well_formed(f):
    assert 42 <= len(f) <= 1514 and f[:6] == GMAC and f[6:12] == netpeer.MY_MAC, "ethernet"
    kind, = struct.unpack("!H", f[12:14])
    if kind == 0x0806:
        assert len(f) == 42 and f[14:22] == struct.pack("!HHBBH", 1, 0x800, 6, 4, 2), "arp header"
        assert f[22:32] == netpeer.MY_MAC + netpeer.MY_IP and f[32:42] == GMAC + netpeer.GUEST_IP, "arp addresses"
        return "arp"
    assert kind == 0x0800, "ethertype"
    h = f[14:34]
    total, = struct.unpack("!H", h[2:4])
    assert h[0] == 0x45 and total == len(f) - 14 and h[6:8] == b"\x40\0" and h[8] == 64, "ip header"
    assert checksum(h) == 0, "ip checksum"
    assert h[12:16] == netpeer.MY_IP and h[16:20] == netpeer.GUEST_IP, "ip addresses"
    d = f[34:]
    if h[9] == 1:
        assert checksum(d) == 0, "icmp checksum"
        return "icmp-%d" % d[0]
    if h[9] == 17:
        n, ck = struct.unpack("!HH", d[4:8])
        assert n == len(d) and ck != 0 and checksum(pseudo(netpeer.MY_IP, netpeer.GUEST_IP, 17, n) + d) == 0, "udp"
        return "udp"
    assert h[9] == 6 and len(d) == 20 and checksum(pseudo(netpeer.MY_IP, netpeer.GUEST_IP, 6, 20) + d) == 0, "tcp"
    return "tcp"

def check(path):
    """Returns (guest frames, {reply kind: count}). Raises AssertionError."""
    frames = read(path)
    kinds, guest, owed = {}, 0, None
    for i, f in enumerate(frames):
        if f[6:12] == netpeer.MY_MAC:
            kind = well_formed(f)
            assert owed is not None and f == owed, "frame %d (%s) is not the peer's answer to the one before" % (i, kind)
            owed = None
            kinds[kind] = kinds.get(kind, 0) + 1
        else:
            assert owed is None, "frame %d: the previous request got no reply" % (i - 1)
            guest += 1
            owed = netpeer.answer(f)
    assert owed is None, "the last request got no reply"
    r = subprocess.run(["tcpdump", "-nn", "-vv", "-r", path], capture_output=True, text=True)
    assert r.returncode == 0, "tcpdump: " + r.stderr[-300:]
    assert "bad cksum" not in r.stdout and "bad udp cksum" not in r.stdout and "wrong icmp cksum" not in r.stdout, "tcpdump reports a bad checksum"
    return guest, kinds
