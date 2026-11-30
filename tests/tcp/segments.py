#!/usr/bin/env python3
"""TCP with hand-made segments from a small guest (no Linux). The expected
replies are written here from RFC 9293 (section 3.10.7.4 for what is accepted,
challenged, ignored or dropped), not taken from spore. A local server records
what reached the host side. usage: segments.py BUILD [CASE ...]"""
import os, socket, struct, sys, threading, time

here = os.path.dirname(os.path.abspath(__file__))
tests = os.path.dirname(here)
# the frame and guest-program helpers of test.py, without running its cases
source = open(tests + "/test.py").read().split('if group == "frames":')[0]
names = {"__file__": tests + "/test.py", "__name__": "helpers"}
argv, sys.argv = sys.argv, [sys.argv[0], sys.argv[1]]
exec(compile(source, tests + "/test.py", "exec"), names)
sys.argv = argv
Prog, ip, eth, checksum, pseudo = (names[n] for n in ("Prog", "ip", "eth", "checksum", "pseudo"))
check, received, GIP, SIP, GMAC, SMAC, PROBE = (names[n] for n in ("check", "received", "GIP", "SIP", "GMAC", "SMAC", "PROBE"))
netpeer = names["netpeer"]

PEER = bytes([192, 0, 2, 1])
GPORT, RPORT = 5000, 9000
FIN, SYN, RST, PSH, ACK = 1, 2, 4, 8, 16
MSS = b"\x02\x04\x05\xb4"

def segment(seq, ack, flags, wnd, data=b"", options=b"", sport=GPORT, dport=RPORT, bad_sum=False, off=None):
    """a segment from the guest, as a whole frame"""
    head = 20 + len(options)
    t = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff, (head // 4) << 4 if off is None else off, flags, wnd, 0, 0) + options + data
    c = checksum(pseudo(GIP, PEER, 6, len(t)) + t) ^ (0x1111 if bad_sum else 0)
    return ip(6, t[:16] + struct.pack("!H", c) + t[18:], dst=PEER)

def reply(seq, ack, flags, wnd, data=b"", options=b"", sport=RPORT, dport=GPORT):
    """the exact frame spore must send"""
    head = 20 + len(options)
    t = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xffffffff, ack & 0xffffffff, (head // 4) << 4, flags, wnd, 0, 0) + options + data
    t = t[:16] + struct.pack("!H", checksum(pseudo(PEER, GIP, 6, len(t)) + t)) + t[18:]
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(t), 0, 0x4000, 64, 6, 0, PEER, GIP)
    h = h[:10] + struct.pack("!H", checksum(h)) + h[12:]
    return GMAC + SMAC + b"\x08\x00" + h + t

class Server:
    def __init__(self, send=b"", reset_after=None):
        self.send, self.log, self.reset_after = send, [], reset_after
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()
    def accept(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()
    def serve(self, c):
        rec = {"data": b"", "end": "open"}
        self.log.append(rec)
        c.settimeout(6)
        if self.reset_after is not None:
            time.sleep(self.reset_after)
            c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            c.close()
            return
        if self.send:
            c.sendall(self.send)
        try:
            while True:
                b = c.recv(4096)
                if not b:
                    rec["end"] = "eof"
                    return
                rec["data"] += b
        except OSError as e:
            rec["end"] = type(e).__name__
        finally:
            c.close()

class Talk:
    """one connection written step by step: what the guest sends, what must come back"""
    def __init__(self, isn=1000, iss=5000, wnd=4000, handshake=True):
        self.g, self.h = isn, iss
        self.p, self.lines, self.n_in, self.n_out = Prog().init(), [], 0, 0
        self.p.post_rx(8)
        if handshake:
            self.tx(segment(isn, 0, SYN, wnd, options=MSS))
            self.rx(reply(iss, isn + 1, SYN | ACK, 65535, options=MSS))
            self.g = isn + 1
            self.h = iss + 1
            self.tx(segment(self.g, self.h, ACK, wnd))
        self.iss = iss
    def tx(self, frame):
        self.p.send(frame)
        self.n_out += 1
    def rx(self, frame):
        assert self.n_in < 8, "too many replies for the posted buffers"
        self.p.got(self.n_in, len(frame))
        self.lines += received(self.n_in, 8, frame)
        self.n_in += 1
    def pause(self):
        # a frame for the supervisor itself: its answer shows that nothing else came first
        self.tx(PROBE)
        self.rx(netpeer.answer(PROBE))
    def run(self, name, server, drops="", want=None, linger_ms=0):
        extra = ["--net", "on", "--tcp-allow", "192.0.2.1:%d=127.0.0.1:%d" % (RPORT, server.port), "--tcp-test-iss", str(self.iss)]
        report = dict(net_drops=drops, net_from_guest=self.n_out)
        report["net_to_guest"] = self.n_in
        check(name, self.p, self.lines, report=report, extra=extra)
        deadline = time.time() + 2
        while want is not None and time.time() < deadline and not (server.log and want(server.log)):
            time.sleep(0.02)
        if want is not None and not (server.log and want(server.log)):
            sys.exit("FAIL %s: the server saw %r" % (name, server.log))

def reset_seen(data=None):
    return lambda log: log[0]["end"] == "ConnectionResetError" and (data is None or log[0]["data"] == data)

CASES = {}
def case(f):
    CASES[f.__name__.replace("_", "-")] = f
    return f

@case
def handshake(name):
    t = Talk(); t.pause()
    # the run ends with the connection open: the host side must see a reset
    t.run(name, s := Server(), want=reset_seen(b""))

@case
def syn_again_gets_the_same_answer(name):
    t = Talk(handshake=False)
    t.tx(segment(1000, 0, SYN, 4000, options=MSS))
    t.rx(reply(5000, 1001, SYN | ACK, 65535, options=MSS))
    t.tx(segment(1000, 0, SYN, 4000, options=MSS))
    t.rx(reply(5000, 1001, SYN | ACK, 65535, options=MSS))
    t.run(name, Server())

@case
def unlisted_port_is_reset(name):
    t = Talk(handshake=False)
    t.tx(segment(1000, 0, SYN, 4000, dport=9001))
    t.rx(reply(0, 1001, RST | ACK, 0, sport=9001))
    s = Server()
    t.run(name, s)
    assert not s.log, "an unlisted port reached the server"

@case
def stray_segment_is_reset(name):
    t = Talk(handshake=False)
    t.tx(segment(1000, 7777, ACK, 4000))
    t.rx(reply(7777, 0, RST, 0))
    t.run(name, Server())

@case
def data_is_acknowledged(name):
    t = Talk()
    t.tx(segment(1001, 5001, ACK | PSH, 4000, b"hello"))
    t.rx(reply(5001, 1006, ACK, 65530))
    t.pause()
    t.run(name, Server(), want=lambda log: log[0]["data"] == b"hello")

@case
def bad_checksum_is_dropped(name):
    t = Talk()
    t.tx(segment(1001, 5001, ACK, 4000, b"evil", bad_sum=True))
    t.pause()
    t.run(name, Server(), drops="tcp_bad:1", want=reset_seen(b""))

@case
def bad_data_offset_is_dropped(name):
    t = Talk()
    t.tx(segment(1001, 5001, ACK, 4000, b"evil", off=0xf0))
    t.tx(segment(1001, 5001, ACK, 4000, b"evil", off=0x40))
    t.pause()
    t.run(name, Server(), drops="tcp_bad:2", want=reset_seen(b""))

@case
def old_and_overlapping_data(name):
    t = Talk()
    t.tx(segment(1001, 5001, ACK, 4000, b"abcde"))
    t.rx(reply(5001, 1006, ACK, 65530))
    # the pause gives the host side time to take the five bytes
    t.pause()
    # straddles old and new: only "fg" is new
    t.tx(segment(1003, 5001, ACK, 4000, b"cdefg"))
    t.rx(reply(5001, 1008, ACK, 65533))
    t.run(name, Server(), want=lambda log: log[0]["data"] == b"abcdefg")

@case
def data_past_a_gap_is_not_taken(name):
    t = Talk()
    t.tx(segment(1011, 5001, ACK, 4000, b"later"))
    t.rx(reply(5001, 1001, ACK, 65535))
    t.pause()
    t.run(name, Server(), want=reset_seen(b""))

@case
def data_outside_the_window(name):
    t = Talk()
    t.tx(segment(1001 + 70000, 5001, ACK, 4000, b"far"))
    t.rx(reply(5001, 1001, ACK, 65535))
    t.pause()
    t.run(name, Server(), want=reset_seen(b""))

@case
def unacceptable_segment_cannot_acknowledge(name):
    # outside the window, but acknowledging data that WAS sent: it must be
    # answered and dropped, so the data stays unacknowledged and is sent again
    t = Talk()
    t.rx(reply(5001, 1001, ACK | PSH, 65535, b"hello"))
    t.tx(segment(1001 + 70000, 5006, ACK, 4000))
    t.rx(reply(5006, 1001, ACK, 65535))
    t.rx(reply(5001, 1001, ACK | PSH, 65535, b"hello"))
    t.tx(segment(1001, 5006, ACK, 4000))
    t.pause()
    t.run(name, Server(send=b"hello"))

@case
def host_reset_reaches_the_guest_as_a_reset(name):
    t = Talk()
    t.rx(reply(5001, 1001, RST | ACK, 0))
    t.pause()
    t.run(name, Server(reset_after=0.5))

@case
def ack_of_unsent_data_drops_the_segment(name):
    t = Talk()
    t.tx(segment(1001, 5001 + 500, ACK, 4000, b"sneaky"))
    t.rx(reply(5001, 1001, ACK, 65535))
    t.pause()
    t.run(name, Server(), want=reset_seen(b""))

@case
def syn_in_open_connection_is_challenged(name):
    t = Talk()
    t.tx(segment(1001, 5001, SYN, 4000))
    t.rx(reply(5001, 1001, ACK, 65535))
    t.tx(segment(999999999, 5001, SYN, 4000))
    t.rx(reply(5001, 1001, ACK, 65535))
    t.run(name, Server())

@case
def reset_outside_the_window_is_ignored(name):
    t = Talk()
    t.tx(segment(1001 + 70000, 0, RST, 0))
    t.pause()
    t.tx(segment(1001, 5001, ACK | PSH, 4000, b"alive"))
    t.rx(reply(5001, 1006, ACK, 65530))
    t.run(name, Server(), want=lambda log: log[0]["data"] == b"alive")

@case
def reset_inside_the_window_is_challenged(name):
    t = Talk()
    t.tx(segment(1001 + 100, 0, RST, 0))
    t.rx(reply(5001, 1001, ACK, 65535))
    t.tx(segment(1001, 5001, ACK | PSH, 4000, b"alive"))
    t.rx(reply(5001, 1006, ACK, 65530))
    t.run(name, Server(), want=lambda log: log[0]["data"] == b"alive")

@case
def exact_reset_reaches_the_host_as_a_reset(name):
    t = Talk()
    t.tx(segment(1001, 0, RST, 0))
    t.pause()
    # the connection is gone: a later segment is a stray
    t.tx(segment(1001, 5001, ACK, 4000))
    t.rx(reply(5001, 0, RST, 0))
    t.run(name, Server(), want=reset_seen(b""))

@case
def wrong_ack_in_handshake_is_reset(name):
    t = Talk(handshake=False)
    t.tx(segment(1000, 0, SYN, 4000, options=MSS))
    t.rx(reply(5000, 1001, SYN | ACK, 65535, options=MSS))
    t.tx(segment(1001, 4000, ACK, 4000))
    t.rx(reply(4000, 1001, RST | ACK, 0))
    t.run(name, Server(), want=reset_seen(b""))

@case
def sequence_numbers_wrap(name):
    t = Talk(isn=0xfffffffc, iss=0xfffffffe, handshake=True)
    t.tx(segment(0xfffffffd, 0xffffffff, ACK | PSH, 4000, b"over-the-top"))
    t.rx(reply(0xffffffff, (0xfffffffd + 12) & 0xffffffff, ACK, 65535 - 12))
    t.pause()
    t.run(name, Server(), want=lambda log: log[0]["data"] == b"over-the-top")

@case
def host_data_across_the_wrap(name):
    t = Talk(iss=0xfffffffd, wnd=4000)
    t.rx(reply(0xfffffffe, 1001, ACK | PSH, 65535, b"hello"))
    t.tx(segment(1001, (0xfffffffe + 5) & 0xffffffff, ACK, 4000))
    t.pause()
    t.run(name, Server(send=b"hello"))

@case
def closed_window_is_probed_and_reopens(name):
    t = Talk(wnd=0)
    # nothing may be sent into a closed window except a probe of one byte
    t.rx(reply(5001, 1001, ACK, 65535, b"h"))
    t.tx(segment(1001, 5001, ACK, 100))
    t.rx(reply(5001, 1001, ACK | PSH, 65535, b"hello"))
    t.tx(segment(1001, 5006, ACK, 100))
    t.pause()
    t.run(name, Server(send=b"hello"))

@case
def lost_acknowledgment_is_retransmitted(name):
    t = Talk()
    t.rx(reply(5001, 1001, ACK | PSH, 65535, b"hello"))
    # no acknowledgment: the same bytes come again
    t.rx(reply(5001, 1001, ACK | PSH, 65535, b"hello"))
    t.tx(segment(1001, 5006, ACK, 4000))
    t.pause()
    t.run(name, Server(send=b"hello"))

wanted = sys.argv[2:] or list(CASES)
for n in wanted:
    CASES[n](n)
print("ok: %d segment cases" % len(wanted))
