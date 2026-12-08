#!/usr/bin/env python3
"""HTTPS from the guest through spore, on the offline DNS test network.
usage: run.py WORK BUILD CASE [BUG]     needs root and KVM; WORK holds https/
CASE  gate ready verify bulk many stream cut plaintext round
BUG (planted, for tests of the tests): insecure | clock"""
import hashlib, json, os, random, subprocess, sys, tempfile, time

here = os.path.dirname(os.path.abspath(__file__))
tests = os.path.dirname(here)
if os.environ.get("SPORE_BLOCKNET") != "1":
    os.environ["SPORE_BLOCKNET"] = "1"
    os.execvp("unshare", ["unshare", "-n", sys.executable, "-B", os.path.abspath(__file__)] + sys.argv[1:])

import types
def load(name, path):
    """the DNS test network, without running its cases"""
    source = open(path).read()
    if source.endswith("\nmain()\n"):
        source = source[:-len("main()\n")]
    else:   # guarded: under its own module name main() does not run
        assert source.endswith('\nif __name__ == "__main__":\n    main()\n')
    m = types.ModuleType(name)
    m.__file__ = path
    exec(compile(source, path, "exec"), m.__dict__)
    return m
sys.path.insert(0, os.path.join(tests, "linux"))
N = load("dnsnet", tests + "/dns/net.py")
sys.path.insert(0, here)
from server import BIG
import nwork, ntest, dwork

B, WEB = N.B, N.WEB
GOOD, OTHER = "file.example.test", "plain.test"      # both resolve to WEB
BUG = ""
# port, and what curl must say. Exit 60: "the certificate could not be verified"
REFUSED = [("unknown authority", GOOD, 8442, "unable to get local issuer certificate"), ("self-signed", GOOD, 8443, "self-signed certificate"),
           ("wrong name", GOOD, 8444, "no alternative certificate subject name matches"), ("expired", GOOD, 8445, "certificate has expired"),
           ("not yet valid", GOOD, 8446, "certificate is not yet valid"), ("good server under another name", OTHER, 8441, "no alternative certificate subject name matches")]
BUNDLE = "--cacert /etc/ssl/test-bundle.crt"

def sha(b):
    return hashlib.sha256(b).hexdigest()

def fetch(name, port, path, extra=BUNDLE, scheme="https"):
    """one guest command: prints curl's exit status, then what it said"""
    flag = "-k " if BUG == "insecure" else ""
    return ("/usr/bin/curl %s-sS --max-time 15 %s -o /tmp/o %s://%s:%d%s 2>/tmp/e; echo \"rc=$? $(busybox tr '\\n' ' ' </tmp/e | busybox head -c 300)\""
            % (flag, extra, scheme, name, port, path))

class Server:
    def __init__(self, x, work):
        self.log = x.net.d + "/https.log"
        p = x.net.start(["nsenter", "-t", str(x.net.world), "-n", sys.executable, "-I", "-B", "-c",
                         "import sys,runpy; sys.argv=sys.argv[1:]; runpy.run_path(sys.argv[0], run_name='__main__')",
                         here + "/server.py", work + "/https/pki", WEB, self.log], stdout=subprocess.PIPE)
        if p.stdout.readline().strip() != b"ready":
            sys.exit("FAIL setup: https server")

def boot(x, work, build, commands, extra=[], stamps=None):
    def at(i):
        def seen(got):
            if stamps is not None:
                stamps[i] = time.time()
        return seen
    steps = nwork.UP + [nwork.ex("route", "ip route add default via 10.77.0.1 && mkdir -p /etc && echo 'nameserver 10.77.0.1' > /etc/resolv.conf && echo ok", "ok")]
    if BUG == "clock":
        steps.append(nwork.ex("clock", "busybox date -s @$(( $(busybox date +%s) + 31536000 )) >/dev/null && echo ok", "ok"))
    steps += [("t%d" % i, c, at(i)) for i, c in enumerate(commands)]
    opts = ["--net-public", "on", "--dns", N.RES, "--dns-name", GOOD, "--dns-name", OTHER] + extra
    rep, answers = ntest.sup_run(work + "/https", build, steps, extra=opts, wrap=N.jail(x), tag="https")
    return rep, [answers.get("t%d" % i, "(none)") for i in range(len(commands))]

def refused(got, words):
    return got.startswith("rc=60 ") and words in got

def gate(x, work, build):
    """no VM, no blocking: the same curl (same hash) and bundles in the jail namespace"""
    root = work + "/https/root"
    if sha(open("/usr/bin/curl", "rb").read()) != sha(open(root + "/usr/bin/curl", "rb").read()):
        sys.exit("FAIL gate: the host's curl is not the guest's")
    def direct(name, port, path, k=False, bundle=root + "/etc/ssl/test-bundle.crt"):
        argv = ["/usr/bin/curl", "-sS", "--max-time", "15", "--cacert", bundle, "--resolve", "%s:%d:%s" % (name, port, WEB), "-o", "/tmp/gate.o", "https://%s:%d%s" % (name, port, path)]
        if k:
            argv.insert(1, "-k")
        r = x.net.inside(x.net.jail, *argv, check=False)
        return "rc=%d %s" % (r.returncode, " ".join(r.stderr.split()))
    runs = []
    for _ in range(2):
        got = [direct(GOOD, 8441, "/small")] + [direct(n, p, "/small") for _, n, p, _ in REFUSED]
        got.append(direct(GOOD, 8441, "/small", bundle=root + "/etc/ssl/certs/ca-certificates.crt"))
        runs.append([g.split(" More details")[0] for g in got])
    if runs[0] != runs[1] or runs[0][0] != "rc=0 ":
        sys.exit("FAIL gate: not the same twice, or the good one failed: %r" % runs)
    for (what, n, p, words), g in zip(REFUSED, runs[0][1:]):
        if not refused(g, words):
            sys.exit("FAIL gate: %s: %s" % (what, g))
        if direct(n, p, "/small", k=True) != "rc=0 ":
            sys.exit("FAIL gate: %s fails even with -k: it is not the certificate that is refused" % what)
    if not refused(runs[0][-1], "unable to get local issuer certificate"):
        sys.exit("FAIL gate: the system bundle trusts the test authority: %s" % runs[0][-1])
    cuts = check_cuts(direct_cuts(x, work), "gate")
    print("ok gate: twice the same; good accepted; %d bad ones refused as certificate errors and accepted with -k; system bundle refuses the test authority; cut-offs directly: %s"
          % (len(REFUSED), cuts))

CUTS = ("/cut", "/cutlen", "/cutchunk", "/reset")

def direct_cuts(x, work):
    """what curl says with no VM: {path: (exit status, bytes, message)}"""
    out = {}
    for p in CUTS:
        r = x.net.inside(x.net.jail, "/usr/bin/curl", "-sS", "--max-time", "15", "--cacert", work + "/https/root/etc/ssl/test-bundle.crt",
                         "--resolve", "%s:8441:%s" % (GOOD, WEB), "-o", "/tmp/gate.o", "-w", "%{size_download}", "https://%s:8441%s" % (GOOD, p), check=False)
        out[p] = (r.returncode, int(r.stdout or -1), " ".join(r.stderr.split()))
    return out

def check_cuts(got, where):
    """a cut with a stated length, a cut chunked reply and a reset must fail.
    "/cut" (no length, no TLS closing message) is curl's known blind spot: it
    reports success. Recorded here, so a change in it is noticed."""
    for p in ("/cutlen", "/cutchunk", "/reset"):
        if got[p][0] == 0:
            sys.exit("FAIL %s: %s ended as success: %r" % (where, p, got[p]))
    if "reset" not in got["/reset"][2].lower():
        sys.exit("FAIL %s: the reset was not seen as a reset: %r" % (where, got["/reset"]))
    if got["/cut"][0] != 0 or got["/cut"][1] != 100000:
        sys.exit("FAIL %s: curl's behaviour on /cut changed: %r" % (where, got["/cut"]))
    return " | ".join("%s exit %d, %d bytes" % (p, got[p][0], got[p][1]) for p in CUTS)

def ready(x, work, build):
    stamps = {}
    cmds = ["busybox date -u +%s", "busybox dmesg | busybox grep -c 'crng init done'"]
    manifest = [l.split() for l in open(work + "/https/manifest.txt") if l.startswith(tuple("0123456789abcdef")) and "  ./" in l]
    cmds.append("cd / && busybox sha256sum %s | busybox sha256sum" % " ".join(p for _, p in manifest))
    start = time.time()
    rep, got = boot(x, work, build, cmds + [fetch(GOOD, 8441, "/small")], stamps=stamps)
    guest = int(got[0])
    if not stamps[0] - 5 <= guest <= stamps[0] + 5:
        sys.exit("FAIL ready: guest clock %d, host %d" % (guest, stamps[0]))
    want = sha("".join("%s  %s\n" % (h, p) for h, p in manifest).encode())
    if got[1].strip() != "1" or got[2].split()[0] != want or got[3].strip() != "rc=0" or len(manifest) < 30:
        sys.exit("FAIL ready: crng %r, manifest %r (%d files), first request %r" % (got[1], got[2][:20], len(manifest), got[3]))
    print("ok ready: guest clock within %.1f s of the host; random pool ready before the first request; %d files match the manifest; first verified request succeeded" % (abs(guest - stamps[0]), len(manifest)))

def verify(x, work, build):
    cmds = [fetch(GOOD, 8441, "/small") + "; busybox sha256sum /tmp/o | busybox cut -d' ' -f1"] + [fetch(n, p, "/small") for _, n, p, _ in REFUSED]
    cmds.append(fetch(GOOD, 8441, "/small", extra=""))
    rep, got = boot(x, work, build, cmds)
    if got[0].split() != ["rc=0", sha(b"hello over tls\n")]:
        sys.exit("FAIL verify: the good server: %r" % got[0])
    for (what, _, _, words), g in zip(REFUSED, got[1:]):
        if not refused(g, words):
            sys.exit("FAIL verify: %s: %r" % (what, g))
    if not refused(got[-1], "unable to get local issuer certificate"):
        sys.exit("FAIL verify: with its system bundle the guest accepted the test authority: %r" % got[-1])
    print("ok verify: through spore, by name: good accepted; %s refused as certificate errors; the system bundle refuses the test authority" % ", ".join(r[0] for r in REFUSED))

def bulk(x, work, build):
    cmds = [fetch(GOOD, 8441, "/big") + "; busybox sha256sum /tmp/o | busybox cut -d' ' -f1; rm /tmp/o",
            "busybox dd if=/dev/urandom of=/tmp/u bs=1M count=16 2>/dev/null; busybox sha256sum /tmp/u | busybox cut -d' ' -f1",
            fetch(GOOD, 8441, "/up", extra=BUNDLE + " --data-binary @/tmp/u") + "; busybox cat /tmp/o"]
    rep, got = boot(x, work, build, cmds)
    if got[0].split() != ["rc=0", sha(BIG)] or got[2].split() != ["rc=0", got[1].strip()]:
        sys.exit("FAIL bulk: %r %r %r" % (got[0][:200], got[1][:80], got[2][:200]))
    print("ok bulk: 16 MiB down and 16 MiB up over TLS, equal SHA-256")

def many(x, work, build):
    one = "/usr/bin/curl -sS --max-time 15 %s https://%s:8441/small 2>&1" % (BUNDLE, GOOD)
    cmds = ["n=0; i=0; while [ $i -lt 20 ]; do [ \"$(%s)\" = 'hello over tls' ] && n=$((n+1)); i=$((i+1)); done; echo $n" % one,
            "for i in 1 2 3 4 5 6 7 8; do (%s >/tmp/p$i) & done; wait; busybox cat /tmp/p* | busybox grep -c '^hello over tls$'" % one]
    rep, got = boot(x, work, build, cmds)
    if [g.strip() for g in got] != ["20", "8"] or rep["tcp_connections"] != 28:
        sys.exit("FAIL many: %r, connections %d" % (got, rep["tcp_connections"]))
    print("ok many: 20 in a row and 8 at once, 28 connections")

STAMP = " | while read -r word i sent; do read -r up rest < /proc/uptime; echo \"$i,$sent,$up\"; done | busybox tr '\\n' ' '; echo"

def stream(x, work, build):
    curl = "/usr/bin/curl -sSN --max-time 15 %s https://%s:8441" % (BUNDLE, GOOD)
    rep, got = boot(x, work, build, [curl + "/stream" + STAMP, curl + "/gap" + STAMP])
    said = []
    for what, text, count in (("stream", got[0], 5), ("gap", got[1], 2)):
        rows = [tuple(map(float, w.split(","))) for w in text.split()]
        if len(rows) != count:
            sys.exit("FAIL stream: %s: %r" % (what, text))
        # the two clocks differ by a constant: the quickest piece fixes it
        base = min(up - sent for _, sent, up in rows)
        late = max(up - sent - base for _, sent, up in rows)
        spread = rows[-1][2] - rows[0][2]
        if late > 1.0 or spread < (rows[-1][1] - rows[0][1]) - 1.0:
            sys.exit("FAIL stream: %s: a piece arrived %.2f s late; first to last %.2f s: %r" % (what, late, spread, rows))
        said.append("%s %d pieces over %.1f s, latest %.2f s behind the quickest" % (what, count, spread, late))
    print("ok stream: pieces reach the guest program as they are sent; " + "; ".join(said))

def cut(x, work, build):
    """through spore: the same status and byte count as with no VM"""
    direct = direct_cuts(x, work)
    check_cuts(direct, "cut, directly")
    cmds = ["/usr/bin/curl -sS --max-time 15 %s -o /tmp/o -w '%%{size_download}' https://%s:8441%s >/tmp/n 2>/tmp/e; echo \"$? $(busybox cat /tmp/n) $(busybox tr '\\n' ' ' </tmp/e)\"" % (BUNDLE, GOOD, p) for p in CUTS]
    rep, got = boot(x, work, build, cmds)
    ours = {}
    for p, g in zip(CUTS, got):
        f = g.split(" ", 2) + [""]
        ours[p] = (int(f[0]), int(f[1]), f[2].strip())
    said = check_cuts(ours, "cut")
    differ = [(p, ours[p][:2], direct[p][:2]) for p in CUTS if ours[p][:2] != direct[p][:2]]
    if differ:
        sys.exit("FAIL cut: through spore differs from direct (path, spore, direct): %r" % differ)
    print("ok cut: through spore the same status and bytes as with no VM: " + said)

def plaintext(x, work, build):
    secret = "marker-%032x" % random.getrandbits(128)
    plain = "plain-%032x" % random.getrandbits(128)
    pcap = work + "/https/tools/frames.pcap"
    cmds = [fetch(GOOD, 8441, "/marker", extra=BUNDLE + " --data %s" % secret), fetch(GOOD, 8091, "/marker", extra="--data %s" % plain, scheme="http")]
    rep, got = boot(x, work, build, cmds, extra=["--pcap", pcap])
    frames = open(pcap, "rb").read()
    arrived = [json.loads(l) for l in open(x.net.d + "/https.log")]
    if [g.strip() for g in got] != ["rc=0", "rc=0"] or len(arrived) != 2:
        sys.exit("FAIL plaintext: %r %r" % (got, arrived))
    if plain.encode() not in frames:
        sys.exit("FAIL plaintext control: the capture does not hold the plain HTTP marker: it proves nothing")
    if secret.encode() in frames:
        sys.exit("FAIL plaintext: the marker sent inside TLS is readable in spore's capture")
    print("ok plaintext: the TLS marker is in no frame of --pcap (%d bytes); the same kind of marker over plain HTTP is" % len(frames))

def round_(x, work, build):
    rep, got = boot(x, work, build, [fetch(GOOD, 8441, "/small"), fetch(GOOD, 8445, "/small")])
    if got[0].strip() != "rc=0" or not refused(got[1], "certificate has expired"):
        sys.exit("FAIL round: %r" % got)
    print("ok round")

CASES = {"gate": gate, "ready": ready, "verify": verify, "bulk": bulk, "many": many, "stream": stream, "cut": cut, "plaintext": plaintext, "round": round_}

def main():
    global BUG
    work, build, case = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]
    BUG = sys.argv[4] if len(sys.argv) > 4 else ""
    with tempfile.TemporaryDirectory() as d:
        x = N.Dns(d)
        try:
            Server(x, work)
            CASES[case](x, work, build)
        except dwork.Failed as e:
            sys.exit("FAIL %s: %s" % (case, str(e)[-1500:]))
        finally:
            x.net.stop()

main()
