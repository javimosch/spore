#!/usr/bin/env python3
"""The test server, separate code from spore. usage: server.py LOG [IP]
Prints its port. The client's first line, MODE:UP:DOWN, picks the behaviour. For
each connection one JSON line goes to LOG: what arrived and how reading ended."""
import hashlib, json, socket, struct, sys, threading, time

# byte i is (i*31 + (i>>8)*7 + (i>>16) + seed) & 255: one 64 KiB block repeats,
# shifted by the block number
BLOCK = bytes(((i * 31 + (i >> 8) * 7) & 255) for i in range(65536))
SHIFT = [bytes((b + k) & 255 for b in range(256)) for k in range(256)]

def pattern(start, n, seed):
    out = bytearray()
    while n:
        k, at = start >> 16, start & 65535
        take = min(n, 65536 - at)
        out += BLOCK[at:at + take].translate(SHIFT[(k + seed) & 255])
        start += take
        n -= take
    return bytes(out)

def reset(c):
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()

def serve(c, log, lock):
    c.settimeout(20)
    head = b""
    while not head.endswith(b"\n"):
        b = c.recv(1)
        if not b:
            return
        head += b
    plan = head.decode().strip()
    mode, up, down = plan.split(":")
    up, down = int(up), int(down)
    rec = {"plan": plan, "got": 0, "end": "none", "sent": 0, "send_error": ""}
    seen = hashlib.sha256()
    def send_all():
        try:
            at = 0
            while at < down:
                n = min(65536, down - at)
                c.sendall(pattern(at, n, 2))
                at += n
                rec["sent"] = at
        except OSError as e:
            rec["send_error"] = type(e).__name__
    def receive(limit):
        try:
            while rec["got"] < limit:
                data = c.recv(min(65536, limit - rec["got"]))
                if not data:
                    rec["end"] = "eof"
                    return
                seen.update(data)
                rec["got"] += len(data)
        except socket.timeout:
            rec["end"] = "timeout"
        except OSError as e:
            rec["end"] = type(e).__name__
    try:
        if mode == "both":              # both directions at once, then close
            t = threading.Thread(target=send_all)
            t.start()
            receive(up)
            t.join()
        elif mode == "reply":           # the request in full, then the reply
            receive(up)
            send_all()
        elif mode == "server-first":    # send, half-close, keep reading
            send_all()
            c.shutdown(socket.SHUT_WR)
            receive(1 << 62)
        elif mode in ("guest-first", "guest-half"):  # read to the end, then send
            receive(1 << 62)
            send_all()
        elif mode == "server-reset":    # part of the reply, then a reset
            send_all()
            time.sleep(0.5)
            reset(c)
        elif mode == "hold":            # keep the connection until the guest ends it
            receive(1 << 62)
        elif mode == "server-abort":    # a reset with the reply still under way
            c.sendall(pattern(0, down // 2, 2))
            rec["sent"] = down // 2
            reset(c)
        elif mode == "guest-abort":     # reads nothing until the client has given up
            time.sleep(2.5)
            receive(1 << 62)
        elif mode == "guest-reset":
            receive(1 << 62)
        elif mode == "server-stall":    # reads nothing for a while
            time.sleep(3)
            receive(up)
            send_all()
        elif mode == "guest-stall":     # sends while the guest reads nothing
            t = threading.Thread(target=send_all)
            t.start()
            receive(up)
            t.join()
    finally:
        try:
            c.close()
        except OSError:
            pass
        rec["h"] = seen.hexdigest()[:16]
        with lock:
            with open(log, "a") as f:
                f.write(json.dumps(rec) + "\n")

def main():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((sys.argv[2] if len(sys.argv) > 2 else "127.0.0.1", 0))
    s.listen(128)
    print(s.getsockname()[1], flush=True)
    lock = threading.Lock()
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c, sys.argv[1], lock), daemon=True).start()

if __name__ == "__main__":
    main()
