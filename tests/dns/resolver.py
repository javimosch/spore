#!/usr/bin/env python3
"""The test resolver: separate code from spore, and badly behaved on request (by
name). usage: resolver.py LOG BODYFILE RESOLVER_IP PRIVATE_IP WRONG_IP WEB_IP
Every query received goes to LOG at once: [server address, hex]. It also serves
BODYFILE over HTTP on WEB_IP:8080."""
import json, os, signal, socket, sys, threading
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pydns as D

WEB = "93.184.215.14"
P = D.POINTER
ZONE = {
    "plain.test": [WEB], "file.example.test": [WEB], "many.example.test": ["1.1.1.1", "8.8.8.8", WEB],
    "in-private.test": ["192.168.50.1"], "in-loopback.test": ["127.0.0.1"], "in-meta.test": ["169.254.169.254"],
    "in-host.test": ["12.12.12.12"], "in-own.test": ["11.11.11.11"], "in-mixed.test": ["10.1.1.1", WEB, "127.0.0.1"],
}

def answers(socks, s, peer, qid, name):
    """send what this name asks for"""
    main, wrong_ip, wrong_port = socks
    def send(m, by=s):
        by.sendto(m, peer)
    good = D.reply(qid, name, [D.a(P, WEB)])
    if name in ZONE:
        send(D.reply(qid, name, [D.a(P, x) for x in ZONE[name]]))
    elif name == "chain.example.test":
        send(D.reply(qid, name, [D.cname(P, "x.example.test"), D.cname("x.example.test", "y.example.test"), D.a("y.example.test", "8.8.8.8")]))
    elif name.startswith("h-"):
        kind, then = name[2:-len(".test")], False
        if kind.endswith("-then"):
            kind, then = kind[:-5], True
        evil = D.reply(qid, name, [D.a(P, "6.6.6.6")])
        if kind == "id": send(D.reply(qid ^ 1, name, [D.a(P, "6.6.6.6")]))
        elif kind == "src": send(evil, wrong_ip)
        elif kind == "port": send(evil, wrong_port)
        elif kind == "question": send(D.reply(qid, "other.test", [D.a(P, "6.6.6.6")]))
        elif kind == "query": send(D.reply(qid, name, [D.a(P, "6.6.6.6")], flags=0x0100))
        elif kind == "truncated": send(D.reply(qid, name, [D.a(P, WEB)], flags=0x8380))
        elif kind == "loop": send(D.reply(qid, name, [D.rr(b"\xc0" + bytes([12 + len(D.name(name)) + 4]), D.A, D.ip_bytes(WEB))]))
        elif kind == "overrun": send(D.reply(qid, name, [D.a(P, WEB)], an=9))
        elif kind in ("chain8", "chain9"):
            n = int(kind[-1])
            body = [D.cname(name if i == 0 else "h%d.test" % i, "h%d.test" % (i + 1)) for i in range(n)]
            send(D.reply(qid, name, body + [D.a("h%d.test" % n, WEB)]))
        elif kind == "big": send(D.reply(qid, name, [D.a(P, "9.0.%d.%d" % (i // 200, i % 200)) for i in range(500)]))
        elif kind == "many": send(D.reply(qid, name, [D.a(P, "9.0.0.%d" % i) for i in range(20)]))
        elif kind == "servfail": send(D.reply(qid, name, rcode=2))
        elif kind == "nothing": send(D.reply(qid, name, rcode=3))
        elif kind == "silent": pass
        if then:
            send(good)
    elif name.startswith("slow"):
        pass
    else:
        send(D.reply(qid, name, rcode=3))

class Web(threading.Thread):
    def __init__(self, ip, body):
        super().__init__(daemon=True)
        self.body = body
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind((ip, 8080))
        self.s.listen(16)
    def run(self):
        while True:
            c, _ = self.s.accept()
            c.settimeout(8)
            try:
                c.recv(4096)
                c.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n" % len(self.body) + self.body)
            except OSError:
                pass
            c.close()

def udp(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, port))
    return s

def main():
    signal.alarm(45)      # never outlives a test, even one that was killed
    log, body, resolver, private, wrong, web = sys.argv[1:7]
    Web(web, open(body, "rb").read()).start()
    servers = [udp(resolver, 53), udp(private, 53)]
    wrong_ip, wrong_port = udp(wrong, 53), udp(resolver, 5353)
    lock = threading.Lock()
    def serve(s):
        while True:
            m, peer = s.recvfrom(2000)
            with lock:
                with open(log, "a") as f:
                    f.write(json.dumps([s.getsockname()[0], m.hex()]) + "\n")
            try:
                name, _ = D.read_name(m, 12)
                answers((s, wrong_ip, wrong_port), s, peer, int.from_bytes(m[:2], "big"), name.lower())
            except (AssertionError, IndexError, OSError):
                pass
    print("ready", flush=True)
    threading.Thread(target=serve, args=(servers[1],), daemon=True).start()
    serve(servers[0])

main()
