#!/usr/bin/env python3
"""Listens on every address of its network namespace. usage: world.py LOG PORT...
Each accepted connection adds a line to LOG at once; then the TCP test server's
protocol runs on it (LOG.rec)."""
import json, os, signal, socket, sys, threading
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tcp"))
import server

def main():
    # never outlives a test, even one that was killed
    signal.alarm(45)
    log, ports = sys.argv[1], [int(p) for p in sys.argv[2:]]
    lock = threading.Lock()
    def one(c):
        try:
            server.serve(c, log + ".rec", lock)
        except (OSError, ValueError):
            pass
    def accept(s):
        while True:
            c, _ = s.accept()
            ip, port = c.getsockname()
            with lock:
                with open(log, "a") as f:
                    f.write(json.dumps([ip, port]) + "\n")
            threading.Thread(target=one, args=(c,), daemon=True).start()
    socks = []
    for p in ports:
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", p))
        s.listen(128)
        socks.append(s)
    print("ready", flush=True)
    for s in socks[1:]:
        threading.Thread(target=accept, args=(s,), daemon=True).start()
    accept(socks[0])

main()
