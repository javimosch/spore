#!/usr/bin/env python3
"""The reference peer: separate code from the supervisor, written before it, by the
same author (so a shared misreading of a protocol would not show).
It speaks QEMU's `-netdev stream` framing: a 4-byte length, then the frame.
usage: netpeer.py SOCKET_PATH"""
import os, socket, struct, sys

MY_MAC = bytes.fromhex("525400000001")
MY_IP = socket.inet_aton("10.77.0.1")
GUEST_IP = socket.inet_aton("10.77.0.2")

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF

def ipv4(proto, payload, dst):
    head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0x4000, 64, proto, 0, MY_IP, dst)
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + payload

def pseudo(src, dst, proto, n):
    return src + dst + struct.pack("!BBH", 0, proto, n)

def answer(frame):
    """The reply frame, or None."""
    if len(frame) < 14:
        return None
    dst, src, kind = frame[:6], frame[6:12], struct.unpack("!H", frame[12:14])[0]
    if dst not in (MY_MAC, b"\xff" * 6):
        return None
    body = frame[14:]
    eth = src + MY_MAC
    if kind == 0x0806 and len(body) >= 28:
        hrd, pro, hln, pln, op = struct.unpack("!HHBBH", body[:8])
        if (hrd, pro, hln, pln, op) == (1, 0x800, 6, 4, 1) and body[24:28] == MY_IP:
            return eth + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x800, 6, 4, 2) + MY_MAC + MY_IP + body[8:18]
        return None
    if kind != 0x0800 or len(body) < 20 or body[0] != 0x45 or dst != MY_MAC:
        return None
    total, = struct.unpack("!H", body[2:4])
    if total < 20 or total > len(body) or checksum(body[:20]) != 0 or struct.unpack("!H", body[6:8])[0] & 0x3FFF:
        return None
    proto, s_ip, d_ip, data = body[9], body[12:16], body[16:20], body[20:total]
    if d_ip != MY_IP or s_ip != GUEST_IP:
        return None
    if proto == 1 and len(data) >= 8 and checksum(data) == 0 and data[0] == 8 and data[1] == 0:
        reply = b"\0\0\0\0" + data[4:]
        reply = reply[:2] + struct.pack("!H", checksum(reply)) + reply[4:]
        return eth + b"\x08\x00" + ipv4(1, reply, s_ip)
    if proto == 17 and len(data) >= 8:
        sport, dport, n, ck = struct.unpack("!HHHH", data[:8])
        if n != len(data) or (ck and checksum(pseudo(s_ip, d_ip, 17, n) + data) != 0):
            return None
        if dport == 7:
            u = struct.pack("!HHHH", 7, sport, n, 0) + data[8:]
            u = u[:6] + struct.pack("!H", checksum(pseudo(MY_IP, s_ip, 17, n) + u) or 0xFFFF) + u[8:]
            return eth + b"\x08\x00" + ipv4(17, u, s_ip)
        err = b"\x03\x03\0\0\0\0\0\0" + body[:28]
        err = err[:2] + struct.pack("!H", checksum(err)) + err[4:]
        return eth + b"\x08\x00" + ipv4(1, err, s_ip)
    if proto == 6 and len(data) >= 20 and checksum(pseudo(s_ip, d_ip, 6, len(data)) + data) == 0:
        sport, dport, seq, ack, off, flags = struct.unpack("!HHIIBB", data[:14])
        if flags & 4:
            return None
        if flags & 16:
            r_seq, r_ack, r_flags = ack, 0, 4
        else:
            payload = len(data) - (off >> 4) * 4
            r_seq, r_ack, r_flags = 0, (seq + payload + bool(flags & 2) + bool(flags & 1)) & 0xFFFFFFFF, 0x14
        t = struct.pack("!HHIIBBHHH", dport, sport, r_seq, r_ack, 0x50, r_flags, 0, 0, 0)
        t = t[:16] + struct.pack("!H", checksum(pseudo(MY_IP, s_ip, 6, 20) + t)) + t[18:]
        return eth + b"\x08\x00" + ipv4(6, t, s_ip)
    return None

def main():
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(sys.argv[1])
    server.listen(1)
    print("ready", flush=True)
    link, _ = server.accept()
    buf = b""
    while True:
        chunk = link.recv(65536)
        if not chunk:
            return
        buf += chunk
        while len(buf) >= 4:
            n, = struct.unpack("!I", buf[:4])
            if len(buf) < 4 + n:
                break
            frame, buf = buf[4:4 + n], buf[4 + n:]
            r = answer(frame)
            if r:
                link.sendall(struct.pack("!I", len(r)) + r)

if __name__ == "__main__":
    main()
