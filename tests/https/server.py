#!/usr/bin/env python3
"""The test HTTPS server, separate code from spore. usage: server.py PKI IP LOG
Ports 8441 good, 8442 unknown authority, 8443 self-signed, 8444 wrong name,
8445 expired, 8446 not yet valid; 8091 the same pages without TLS."""
import hashlib, json, random, signal, socket, ssl, struct, sys, threading, time

CASES = {8441: "good", 8442: "unknown", 8443: "selfsigned", 8444: "wrongname", 8445: "expired", 8446: "notyet"}
BIG = random.Random(16).randbytes(16 * 1048576)

def read_request(c):
    data = b""
    while b"\r\n\r\n" not in data:
        got = c.recv(65536)
        if not got:
            return None, b""
        data += got
    head, _, body = data.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n")[1:]:
        k, _, v = line.partition(b":")
        if k.lower() == b"content-length":
            length = int(v)
        if k.lower() == b"expect":
            c.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
    parts = [body]
    have = len(body)
    while have < length:
        got = c.recv(65536)
        if not got:
            break
        parts.append(got)
        have += len(got)
    return head.split()[1].decode(), b"".join(parts)

def page(c, body):
    c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)

def chunk(c, text):
    c.sendall(b"%x\r\n%s\r\n" % (len(text), text))

def serve(c, log):
    path, body = read_request(c)
    if path is None:
        return
    with open(log, "a") as f:
        f.write(json.dumps([path, len(body)]) + "\n")
    if path == "/small":
        page(c, b"hello over tls\n")
    elif path == "/big":
        page(c, BIG)
    elif path in ("/up", "/marker"):
        page(c, hashlib.sha256(body).hexdigest().encode() + b"\n")
    elif path in ("/stream", "/gap"):
        c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        pauses = [1, 1, 1, 1] if path == "/stream" else [10]
        for i, pause in enumerate([0] + pauses):
            time.sleep(pause)
            chunk(c, b"piece %d %.3f\n" % (i, time.monotonic()))
        c.sendall(b"0\r\n\r\n")
    elif path in ("/cut", "/cutlen"):
        # half a body, then the TCP stream ends with no TLS closing message
        length = b"Content-Length: 200000\r\n" if path == "/cutlen" else b""
        c.sendall(b"HTTP/1.1 200 OK\r\n" + length + b"Connection: close\r\n\r\n" + BIG[:100000])
        time.sleep(0.5)
        return "no-close-notify"
    elif path == "/cutchunk":
        # chunked, as model replies often are: the last chunk never comes
        c.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
        chunk(c, BIG[:100000])
        time.sleep(0.5)
        return "no-close-notify"
    elif path == "/reset":
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 200000\r\nConnection: close\r\n\r\n" + BIG[:100000])
        time.sleep(1)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        return "no-close-notify"

def handle(raw, context, log):
    raw.settimeout(20)
    try:
        c = context.wrap_socket(raw, server_side=True) if context else raw
    except (OSError, ssl.SSLError):
        raw.close()
        return
    try:
        if serve(c, log) is None and context:
            c.unwrap().close()      # TLS's closing message, then TCP's
            return
    except (OSError, ssl.SSLError, ValueError):
        pass
    c.close()

def listen(ip, port, context, log):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ip, port))
    s.listen(32)
    def loop():
        while True:
            raw, _ = s.accept()
            threading.Thread(target=handle, args=(raw, context, log), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()

def main():
    signal.alarm(45)      # never outlives a test
    pki, ip, log = sys.argv[1:4]
    for port, name in CASES.items():
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain("%s/%s.crt" % (pki, name), "%s/%s.key" % (pki, name))
        listen(ip, port, context, log)
    listen(ip, 8091, None, log)
    print("ready", flush=True)
    time.sleep(60)

if __name__ == "__main__":
    main()
