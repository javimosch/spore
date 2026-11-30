#!/usr/bin/env python3
"""What spore asks of the host network when destinations are allowed.
usage: evidence.py WORK BUILD trace|canary|capture
trace    system calls: TCP sockets only, connect only to listed addresses,
         no bind, listen, UDP or name lookup
canary   listeners that are NOT listed (another port, another address) hear
         nothing although the guest tries to reach them; the listed one does
capture  every frame of a run with loss, read by tcpdump: no bad checksum"""
import os, re, secrets, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
import run, cases, nwork, ntest, dwork

IP = run.GUEST_VIEW
CALLS = ntest.NET_CALLS

def trace(work, build, srv, d):
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port)]
    steps = nwork.UP + [nwork.ex("route", "ip route add 192.0.2.0/24 via 10.77.0.1 && echo ok", "ok"),
        nwork.ex("a", "tcpc %s 9000 both:1000:1000 | grep -c 'bad=0 end=eof'" % IP, "1"),
        nwork.ex("b", "tcpc %s 9000 server-reset:0:100 | grep -c 'end=reset'" % IP, "1"),
        nwork.ex("c", "tcpc %s 9001 both:1:1" % IP, "connect=refused"),
        nwork.ex("d", "netprobe 2>/dev/null; tcpc 10.77.0.1 80 both:1:1", "connect=refused")]
    log = d + "/strace"
    ntest.sup_run(work, build, steps, extra=["--tcp-allow", allow[0]], tag="trace",
                  wrap=["strace", "-f", "-o", log, "-e", "trace=" + CALLS + ",openat"])
    lines = open(log).read().splitlines()
    if not any("/dev/kvm" in l for l in lines):
        sys.exit("FAIL the trace saw nothing")
    made = [l for l in lines if re.search(r"\b(%s)\(" % CALLS.replace(",", "|"), l)]
    sockets = [l for l in made if re.search(r"\bsocket\(", l)]
    connects = [l for l in made if re.search(r"\bconnect\(", l)]
    listed = "sin_port=htons(%d), sin_addr=inet_addr(\"127.0.0.1\")" % srv.port
    bad = []
    bad += [l for l in sockets if not re.search(r"socket\(AF_INET, SOCK_STREAM", l)]
    # the abort of a reset connection is a connect to AF_UNSPEC
    bad += [l for l in connects if listed not in l and "sa_family=AF_UNSPEC" not in l]
    bad += [l for l in made if re.search(r"\b(bind|listen|accept4?|socketpair|sendmsg|sendmmsg|recvmmsg)\(", l)]
    bad += [l for l in lines if re.search(r'openat\(.*"/(etc/(hosts|resolv\.conf|nsswitch\.conf)|dev/net)', l)]
    good = [l for l in connects if listed in l]
    if bad or len(good) != 2 or len(sockets) != 2:
        sys.exit("FAIL trace: %d sockets, %d connects to the list; not allowed:\n%s" % (len(sockets), len(good), "\n".join(bad[:8])))
    kinds = sorted(set(re.search(r"\b(%s)\(" % CALLS.replace(",", "|"), l).group(1) for l in made))
    print("ok trace: 2 TCP sockets, 2 connects, both to the listed address; calls seen: %s" % " ".join(kinds))

def canary(work, build, srv, d):
    mark = "canary" + secrets.token_hex(8)
    own = ntest.Canary("127.0.0.1")
    host_ip = subprocess.run(["sh", "-c", "ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | head -1"], capture_output=True, text=True).stdout.strip()
    other = ntest.Canary(host_ip) if host_ip else own
    # the canaries do hear a host process
    import socket
    for c in (own, other):
        s = socket.create_connection((c.ip, c.port), timeout=2); s.sendall(b"before"); s.close()
    time.sleep(0.5)
    if not own.got or not other.got:
        sys.exit("FAIL a canary does not hear a host process")
    own.got.clear(); other.got.clear()
    allow = ["%s:9000=127.0.0.1:%d" % (IP, srv.port)]
    steps = nwork.UP + [nwork.ex("route", "ip route add default via 10.77.0.1 && echo ok", "ok")]
    # the guest asks for the canaries by their real addresses and ports
    for i, (ip, port) in enumerate([("127.0.0.1", own.port), (host_ip or "198.51.100.1", other.port), (IP, own.port), ("198.51.100.7", own.port), ("10.77.0.1", own.port)]):
        cmd = "tcpc %s %d both:%s:1 | cut -d= -f1" % (ip, port, "0")
        if ip == "127.0.0.1":
            cmd = "echo skipped-loopback-stays-in-guest"
        steps.append(nwork.ex("try%d" % i, cmd, "skipped-loopback-stays-in-guest" if ip == "127.0.0.1" else "connect"))
    steps.append(nwork.ex("listed", "tcpc %s 9000 both:300:300 | grep -c 'bad=0 end=eof'" % IP, "1"))
    ntest.sup_run(work, build, steps, extra=["--tcp-allow", allow[0]], tag="canary")
    time.sleep(0.5)
    heard = own.got + (other.got if other is not own else [])
    if heard:
        sys.exit("FAIL A CANARY HEARD THE GUEST: %r" % heard[:3])
    if not any(r["got"] == 300 for r in srv.records()):
        sys.exit("FAIL the listed server heard nothing: the run proves nothing")
    print("ok canary: nothing on loopback or the host's own address %s; the listed server was reached" % ("(present)" if host_ip else "(none)"))

def capture(work, build, srv, d):
    pcap = d + "/frames.pcap"
    steps = nwork.UP + [nwork.ex("route", "ip route add 192.0.2.0/24 via 10.77.0.1 && echo ok", "ok")]
    for i, plan in enumerate(["both:70000:70000", "server-reset:0:3000", "guest-half:0:5000"]):
        steps.append(nwork.ex("t%d" % i, "tcpc %s 9000 %s | grep -c 'bad=0 end='" % (IP, plan), "1"))
    steps.append(nwork.ex("settle", "sleep 3; echo ok", "ok"))
    rep, _ = ntest.sup_run(work, build, steps, tag="capture", extra=["--tcp-allow", "%s:9000=127.0.0.1:%d" % (IP, srv.port),
        "--pcap", pcap, "--tcp-lose", "g:data:2,h:data:2,h:synack:1,g:fin:1"])
    out = subprocess.run(["tcpdump", "-r", pcap, "-nn", "-vv", "tcp"], capture_output=True, text=True).stdout
    segments = len(re.findall(r"cksum 0x[0-9a-f]+", out))
    correct = len(re.findall(r"cksum 0x[0-9a-f]+ \(correct\)", out))
    ip_bad = re.findall(r"bad cksum|incorrect|truncated|\[\|", out)
    if segments < 60 or correct != segments or ip_bad or not rep["tcp_lost_frames"]:
        sys.exit("FAIL capture: %d segments, %d correct, problems %r" % (segments, correct, ip_bad[:5]))
    print("ok capture: tcpdump reports %d of %d TCP checksums correct, nothing bad or truncated" % (correct, segments))

if __name__ == "__main__":
    work, build, name = sys.argv[1:4]
    with tempfile.TemporaryDirectory() as d:
        server = run.Server(d)
        try:
            {"trace": trace, "canary": canary, "capture": capture}[name](work, build, server, d)
        except dwork.Failed as e:
            sys.exit("FAIL %s: %s" % (name, str(e)[-1500:]))
        finally:
            server.stop()
