#!/usr/bin/env python3
"""The gate: QEMU (with NO host network) joined to netpeer.py by raw frames.
usage: nref.py WORK full|short TAG"""
import json, os, secrets, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nwork, dwork

BASE = "console=ttyS0 reboot=k panic=-1 acpi=off pci=off random.trust_cpu=on"

def main():
    work, kind, tag = sys.argv[1:4]
    here = os.path.dirname(os.path.abspath(__file__))
    with tempfile.TemporaryDirectory() as d:
        sock = d + "/link"
        peer = subprocess.Popen([sys.executable, "-I", "-B", os.path.dirname(here) + "/netpeer.py", sock], stdout=subprocess.PIPE)
        try:
            if peer.stdout.readline().strip() != b"ready":
                sys.exit("GATE FAILS: the peer did not start")
            argv = ["timeout", "-s", "KILL", "28", "unshare", "-n", "qemu-system-x86_64", "-M", "microvm,acpi=off,isa-serial=on,rtc=on", "-enable-kvm", "-cpu", "host",
                    "-m", "512", "-smp", "1", "-nodefaults", "-no-user-config", "-display", "none", "-serial", "stdio", "-no-reboot", "-device", "i8042",
                    "-kernel", work + "/vmlinuz", "-initrd", work + "/initramfs.gz", "-append", BASE,
                    "-netdev", "stream,id=n0,server=off,addr.type=unix,addr.path=" + sock,
                    "-device", "virtio-net-device,netdev=n0,mac=" + nwork.GUEST_MAC]
            nonce = secrets.token_hex(8)
            try:
                answers, code, err, out = dwork.run(argv, nonce, nwork.steps(kind), 26)
            except dwork.Failed as e:
                sys.exit("GATE FAILS: %s" % e)
        finally:
            peer.kill()
            peer.wait()
    open(work + "/tools/qemu-%s.log" % kind, "wb").write(out)
    if code != 0 or b"Kernel panic" in out:
        sys.exit("GATE FAILS: exit %d %r" % (code, err[-300:]))
    json.dump(answers, open(work + "/tools/ref-%s-%s.json" % (kind, tag), "w"), indent=1)
    print("%s run %s passed: %d steps; %s" % (kind, tag, len(answers), answers.get("burst", answers.get("echo"))))

if __name__ == "__main__":
    main()
