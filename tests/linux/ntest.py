#!/usr/bin/env python3
"""Linux with the network card. usage: ntest.py WORK SUPDIR CASE [ARG]
CASE: full, nonet (under unshare -n), trace, canary, rounds N, repeat, disk"""
import json, os, re, secrets, select, socket, subprocess, sys, tempfile, threading, time
here = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, here)
sys.path.insert(1, os.path.dirname(here))     # netpeer.py
import nwork, nref, pcapcheck, dwork, hostdisk

CMDLINE = nref.BASE + " virtio_mmio.device=4K@0xd0001000:6"
DISKARG = " virtio_mmio.device=4K@0xd0000000:5"
LOOPBACK_PORT = 47999
NET_CALLS = "socket,socketpair,connect,bind,listen,accept,accept4,sendto,sendmsg,sendmmsg,recvfrom,recvmsg,recvmmsg"

EGRESS = ("--tcp-allow", "--net-public", "--dns")

def isolate_for(extra):
    """The host-egress flags need --isolate off (the command line refuses them
    otherwise, exit 80); everything else runs isolated unless NTEST_ISOLATE says."""
    if any(a in EGRESS for a in extra):
        return "off"
    return os.environ.get("NTEST_ISOLATE", "on")

def sup_argv(work, sup, d, nonce, todo, extra=[], cmdline=CMDLINE):
    open(d + "/expect", "w").write("\n".join(dwork.markers(nonce, todo)) + "\n")
    return [sup + "/spore", work + "/vmlinuz", "--initrd", work + "/initramfs.gz", "--cmdline", cmdline,
            "--report", d + "/report.json", "--expect-file", d + "/expect", "--net", "on",
            "--isolate", isolate_for(extra)] + extra

def sup_run(work, sup, todo, extra=[], wrap=[], tag="last", limit=26, cmdline=CMDLINE):
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        try:
            answers, code, err, out = dwork.run(wrap + sup_argv(work, sup, d, nonce, todo, extra, cmdline), nonce, todo, limit)
        except dwork.Failed as e:
            rep = open(d + "/report.json").read() if os.path.exists(d + "/report.json") else "(no report)"
            raise dwork.Failed("%s\nreport: %s" % (e, rep))
        open(work + "/tools/sup-%s.log" % tag, "wb").write(out)
        rep = json.load(open(d + "/report.json"))
    if code != 0 or rep["status"] != "ok":
        raise dwork.Failed("exit %d %r %r" % (code, rep, err[-300:]))
    with open(work + "/tools/ports.txt", "a") as f:
        f.write(rep["unknown_ports"] + "\n")
    return rep, answers

def compare(work, kind, answers):
    ref = json.load(open(work + "/tools/ref-%s-1.json" % kind))
    if set(ref) != set(answers):
        raise dwork.Failed("different steps answered")
    for k in ref:
        if k != "burst" and ref[k] != answers[k]:
            raise dwork.Failed("%s differs from the reference: %r vs %r" % (k, answers[k], ref[k]))

def describe(rep, answers):
    return "%s; %d frames from the guest, %d replies, queue peak %d; drops: %s" % (
        answers.get("burst", ""), rep["net_from_guest"], rep["net_to_guest"], rep["net_queue_peak"], rep["net_drops"] or "none")

def full(work, sup, wrap=[], tag="full", extra=[]):
    rep, answers = sup_run(work, sup, nwork.steps("full"), extra=extra, wrap=wrap, tag=tag)
    compare(work, "full", answers)
    if rep["net_bad_access"]:
        raise dwork.Failed("bad register accesses: %r" % rep)
    return rep, answers

class Canary:
    """TCP and UDP listeners that record everything that reaches them."""
    def __init__(self, ip, port=0):
        self.ip, self.got, self.socks = ip, [], []
        t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind((ip, port)); t.listen(8)
        self.port = t.getsockname()[1]
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind((ip, self.port))
        self.socks = [t, u]
        self.stop = False
        self.thread = threading.Thread(target=self.watch, daemon=True)
        self.thread.start()
    def watch(self):
        while not self.stop:
            for s in select.select(self.socks, [], [], 0.05)[0]:
                if s.type == socket.SOCK_STREAM:
                    c, who = s.accept(); c.settimeout(0.3)
                    try:
                        data = c.recv(4096)
                    except OSError:
                        data = b""
                    self.got.append(("tcp", data)); c.close()
                else:
                    self.got.append(("udp", s.recvfrom(4096)[0]))
    def positive_control(self):
        """a host process CAN reach it; returns once both arrived, then forgets"""
        c = socket.create_connection((self.ip, self.port), timeout=2); c.sendall(b"control"); c.close()
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"control", (self.ip, self.port))
        end = time.time() + 2
        while time.time() < end and len(self.got) < 2:
            time.sleep(0.02)
        if sorted(self.got) != [("tcp", b"control"), ("udp", b"control")]:
            raise dwork.Failed("the canary on %s does not hear a host process: %r" % (self.ip, self.got))
        self.got.clear()

def host_addresses():
    own = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", subprocess.run(["ip", "-4", "addr", "show", "scope", "global"], capture_output=True, text=True).stdout).group(1)
    gateway = re.search(r"default via (\S+)", subprocess.run(["ip", "route"], capture_output=True, text=True).stdout).group(1)
    dns = [l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver") and "." in l.split()[1]]
    return own, gateway, dns[0]

def canary(work, sup):
    own, gateway, dns = host_addresses()
    canaries = [Canary("127.0.0.1", LOOPBACK_PORT), Canary(own)]
    for c in canaries:
        c.positive_control()
    nonce = "canary" + secrets.token_hex(8)
    # (address, port): both canaries, then places the guest has no business
    targets = [(c.ip, c.port) for c in canaries] + [(gateway, 80), (dns, 53), ("192.168.99.99", 80), ("93.184.215.14", 443)]
    todo = nwork.UP + [nwork.ex("route", "ip route add default via 10.77.0.1 && echo ok", "ok")]
    for i, (ip, port) in enumerate(targets):
        todo.append(("udp%d" % i, "netprobe udpsend %s %d %s 2>&1" % (ip, port, nonce), None))
        todo.append(("tcp%d" % i, "netprobe tcp %s %d" % (ip, port), None))
        todo.append(("ping%d" % i, "ping -c 1 -W 1 %s >/dev/null 2>&1; echo $?" % ip, None))
    rep, answers = sup_run(work, sup, todo, tag="canary")
    time.sleep(0.3)
    # what the guest got through is judged FIRST, before our own control traffic
    heard = [(c.ip, list(c.got)) for c in canaries if c.got]
    if heard:
        raise dwork.Failed("A CANARY HEARD THE GUEST (%d messages, guest value %s): %r" % (
            sum(len(g) for _, g in heard), "present" if nonce.encode() in repr(heard).encode() else "absent", heard))
    for c in canaries:
        c.positive_control()                      # still listening afterwards
        c.stop = True
    bad = {k: v for k, v in answers.items() if (k.startswith("tcp") and v == "connected") or (k.startswith("ping") and v == "0")}
    drops = dict((p.split(":")[0], int(p.split(":")[1])) for p in rep["net_drops"].split())
    # every probe off the guest's own loopback must have arrived here and died
    outward = len(targets) - 1
    if bad or drops.get("other_destination", 0) < outward * 5:
        raise dwork.Failed("probes: %r, drops %r" % (bad, drops))
    sent = [answers["udp%d" % i] for i in range(len(targets))]
    print("PASS canary: %d targets; canaries on loopback and own address heard nothing (host control heard before and after);" % len(targets))
    print("  guest results: udp %s; tcp %s" % (sent, [answers["tcp%d" % i] for i in range(len(targets))]))
    print("  supervisor dropped %d frames as other_destination" % drops["other_destination"])

def trace(work, sup):
    log = work + "/tools/net.trace"
    rep, answers = full(work, sup, wrap=["strace", "-f", "--seccomp-bpf", "-o", log, "-e", "trace=" + NET_CALLS + ",openat,open"], tag="trace")
    lines = open(log).read().splitlines()
    calls = [l for l in lines if re.match(r"\d+\s+(%s)\(" % NET_CALLS.replace(",", "|"), l)]
    opens = [l for l in lines if re.match(r"\d+\s+open(at)?\(", l)]
    devices = [l for l in opens if "/dev/net" in l or "socket" in l]
    if calls or devices or not any("/dev/kvm" in l for l in opens):
        raise dwork.Failed("network calls %r, devices %r, %d opens seen" % (calls[:4], devices[:4], len(opens)))
    print("PASS trace: full workload, 0 network system calls, no /dev/net open (%d opens traced, /dev/kvm among them)" % len(opens))

def disk_and_net(work, sup):
    image = work + "/tools/both.img"
    hostdisk.make(image)
    disk = dwork.steps("short", 1)
    todo = disk + [(("net-" + s[0]),) + tuple(s[1:]) for s in nwork.steps("short")]
    rep, _ = sup_run(work, sup, todo, extra=["--disk", image], tag="both", cmdline=CMDLINE + DISKARG)
    bad = hostdisk.verify(image, dwork.after_boot1("short"))
    if bad or rep["disk_writes"] == 0 or rep["net_to_guest"] == 0:
        raise dwork.Failed("host check %s; %r" % (bad, rep))
    print("PASS disk and network together: %d disk writes, %d flushes, %d network replies, host disk check clean" % (rep["disk_writes"], rep["disk_flushes"], rep["net_to_guest"]))

def repeat(work, sup):
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        todo = nwork.steps("short")
        vm = dwork.VM(sup_argv(work, sup, d, nonce, todo, ["--repeat", "3"]), 27)
        try:
            for _ in range(3):
                vm.until(b"READY\n")
                for step in todo:
                    dwork.do_step(vm, nonce, step)
                vm.send(b"reboot -f\n")
            while select.select([vm.p.stdout], [], [], max(0, vm.end - time.time()))[0]:
                if not os.read(vm.p.stdout.fileno(), 65536):
                    break
            code = vm.p.wait(timeout=5)
        finally:
            dwork.close(vm)
        j = json.load(open(d + "/report.json"))
    if not (code == 0 and j["status"] == "ok" and j["runs"] == 3 and not (j["fd_growth"] or j["kvm_maps"] or j["thread_growth"] or j["lock_growth"]) and j["vm_growth_kib"] < 65536):
        raise dwork.Failed("exit %d %r" % (code, j))
    print("PASS repeat: 3 Linux boots in one process; threads +0, fds +0, locks +0, kvm maps 0, address space +%d KiB" % j["vm_growth_kib"])

def main():
    work, sup, case = sys.argv[1:4]
    try:
        if case == "full":
            cap = work + "/tools/full.pcap"
            rep, answers = full(work, sup, extra=["--pcap", cap])
            print("PASS full: %d answers equal to the QEMU reference" % (len(answers) - 1))
            print("  " + describe(rep, answers))
            guest, kinds = pcapcheck.check(cap)
            if guest != rep["net_from_guest"]:
                raise dwork.Failed("capture holds %d guest frames, report says %d" % (guest, rep["net_from_guest"]))
            print("PASS capture: %d guest frames; %d replies, each equal to the independent peer's and well formed %r; tcpdump reads it" % (guest, sum(kinds.values()), kinds))
        elif case == "nonet":
            rep, answers = full(work, sup, wrap=["unshare", "-n"], tag="nonet")
            print("PASS under unshare -n: %d answers equal to the reference" % (len(answers) - 1))
            print("  " + describe(rep, answers))
        elif case == "trace":
            trace(work, sup)
        elif case == "canary":
            canary(work, sup)
        elif case == "disk":
            disk_and_net(work, sup)
        elif case == "repeat":
            repeat(work, sup)
        elif case == "rounds":
            n, failures = int(sys.argv[4]), []
            for i in range(n):
                try:
                    rep, answers = sup_run(work, sup, nwork.steps("short"), tag="round-%d" % os.getpid())
                    compare(work, "short", answers)
                except dwork.Failed as e:
                    failures.append("boot %d: %s" % (i, str(e)[:600]))
            print("rounds: %d of %d passed" % (n - len(failures), n))
            for f in failures:
                print("  " + f)
            sys.exit(1 if failures else 0)
        else:
            sys.exit("unknown case")
    except (dwork.Failed, AssertionError) as e:
        sys.exit("FAIL %s: %s" % (case, e))

if __name__ == "__main__":
    main()
