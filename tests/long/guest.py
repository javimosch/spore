"""One interactive run of spore, for the long-run checks."""
import json, os, secrets, select, signal, subprocess, sys, tempfile, time
here = os.path.dirname(os.path.abspath(__file__))
for d in ("linux", "tcp", "dns", "block", ""):
    sys.path.insert(0, os.path.join(os.path.dirname(here), d))
import dtest, nwork, ntest
from reference import CMDLINE as SERIAL

RAM = 300
KINDS = {"serial": ("serial", SERIAL), "disk": ("disk", dtest.CMDLINE), "net": ("tcp", ntest.CMDLINE), "both": ("tcp", ntest.CMDLINE + ntest.DISKARG)}

def fail(text):
    sys.exit("FAIL " + text)

def resident(pid, a, b):
    with open("/proc/%d/pagemap" % pid, "rb") as f:
        f.seek(a // 4096 * 8)
        raw = f.read((b - a) // 4096 * 8)
    return 4 * sum(1 for i in range(7, len(raw), 8) if raw[i] & 0x80)

def serving(pid):
    """the process that holds the guest: under --isolate (the default) spore
    is a reaper whose one child runs the guest; without isolation, spore itself"""
    try:
        kids = open("/proc/%d/task/%d/children" % (pid, pid)).read().split()
    except OSError:
        return pid
    return int(kids[0]) if len(kids) == 1 else pid

def memory(pid):
    pid = serving(pid)
    """resident KiB of everything but guest RAM. The guest mapping starts 2 MiB
    aligned; a malloc arena merged onto its high end is counted as outside."""
    other, found, take = 0, 0, None
    for line in open("/proc/%d/smaps" % pid):
        f = line.split()
        if "-" in f[0] and not f[0].endswith(":"):
            a, b = (int(x, 16) for x in f[0].split("-"))
            take = None
            if RAM << 20 <= b - a < (RAM + 80) << 20:
                if b - a > RAM << 20 and a % (2 << 20):
                    fail("unexpected memory layout %x-%x" % (a, b))
                found += 1
                take = resident(pid, a + (RAM << 20), b) if b - a > RAM << 20 else 0
        elif f[0] == "Rss:":
            if take is None:
                other += int(f[1])
            else:
                other += take
    if found != 1:
        fail("guest RAM mapping found %d times" % found)
    return other

class Guest:
    def __init__(self, work, build, kind="serial", flags=[], wrap=[], timeout="none", output="none", ready=True, preexec=None):
        area, cmdline = KINDS[kind]
        self.d = tempfile.mkdtemp()
        self.report_path = self.d + "/report.json"
        open(self.d + "/expect", "w").write("READY\n")
        argv = wrap + [build + "/spore", "%s/%s/vmlinuz" % (work, area), "--initrd", "%s/%s/initramfs.gz" % (work, area),
                       "--cmdline", cmdline, "--ram-mib", str(RAM), "--timeout-ms", timeout, "--max-output", output,
                       "--expect-file", self.d + "/expect", "--report", self.report_path]
        if kind in ("net", "both"):
            argv += ["--net", "on"]
        # the host-egress flags need --isolate off (the command line refuses them otherwise)
        if any(a in ("--tcp-allow", "--net-public", "--dns") for a in flags) and "--isolate" not in flags:
            argv += ["--isolate", "off"]
        self.started = time.time()
        self.p = subprocess.Popen(argv + flags, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, preexec_fn=preexec)
        self.buf = bytearray()
        self.n = 0
        if ready:
            self.until(b"READY\n", 12)
            if kind in ("net", "both"):
                for step in nwork.UP:
                    self.cmd(step[1])
                self.cmd("ip route add default via 10.77.0.1; mkdir -p /etc; echo 'nameserver 10.77.0.1' > /etc/resolv.conf")

    def pump(self, wait):
        if not select.select([self.p.stdout], [], [], max(0, wait))[0]:
            return True
        c = os.read(self.p.stdout.fileno(), 65536)
        self.buf += c
        return bool(c)

    def until(self, mark, secs=10):
        end = time.time() + secs
        seen = 0
        while True:
            at = self.buf.find(mark, seen)
            if at >= 0:
                got = bytes(self.buf[:at])
                del self.buf[:at + len(mark)]
                return got
            seen = max(0, len(self.buf) - len(mark))
            if time.time() >= end or not self.pump(end - time.time()):
                fail("waiting for %r: %r" % (mark, bytes(self.buf[-400:])))

    def send(self, text):
        self.p.stdin.write(text.encode() if isinstance(text, str) else text)
        self.p.stdin.flush()

    def start(self, command):
        """type a command; returns the mark that follows its output"""
        self.n += 1
        self.send("printf '@B%d\\n'; %s; printf '@E%d\\n'\n" % (self.n, command, self.n))
        self.until(b"@B%d\n" % self.n)
        return b"@E%d\n" % self.n

    def cmd(self, command, secs=10):
        return self.until(self.start(command), secs).decode("latin-1").strip("\n")

    def memory(self):
        return memory(self.p.pid)

    def server(self):
        return serving(self.p.pid)

    def signal(self, sig=signal.SIGTERM):
        self.p.send_signal(sig)

    def end(self, secs=10, read=True):
        """(exit code, report, seconds waited)"""
        t = time.time()
        while self.p.poll() is None:
            if time.time() - t > secs:
                fail("spore did not end within %s s" % secs)
            if read and not self.pump(0.05):
                break
            if not read:
                time.sleep(0.02)
        code = self.p.wait(timeout=max(0.1, secs - (time.time() - t)))
        took = time.time() - t
        while read and self.pump(0.05) and select.select([self.p.stdout], [], [], 0)[0]:
            pass
        if not os.path.exists(self.report_path):
            fail("no report; exit %d %r" % (code, self.p.stderr.read()[-300:]))
        return code, json.load(open(self.report_path)), took

    def close(self):
        if self.p.poll() is None:
            self.p.kill()
            self.p.wait()
