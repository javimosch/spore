#!/usr/bin/env python3
"""The gate: the workload under QEMU, twice. usage: reference.py WORK [full|short]"""
import json, os, secrets, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import workload

CMDLINE = "console=ttyS0 reboot=k panic=-1 acpi=off pci=off random.trust_cpu=on"

def main():
    work, kind, which = sys.argv[1], sys.argv[2], sys.argv[3]
    nonce = secrets.token_hex(8)
    argv = ["timeout", "-s", "KILL", "28", "qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-m", "512", "-smp", "1", "-nodefaults",
            "-display", "none", "-serial", "stdio", "-no-reboot", "-kernel", work + "/vmlinuz",
            "-initrd", work + "/initramfs.gz", "-append", CMDLINE]
    try:
        answers, times, code, err, out = workload.run(argv, nonce, kind, 26)
    except workload.Failed as e:
        sys.exit("GATE FAILS: %s" % e)
    open(work + "/tools/ref-%s-%s.log" % (kind, which), "wb").write(out)
    if code != 0 or b"Kernel panic" in out:
        sys.exit("GATE FAILS: exit %d %r" % (code, err[-300:]))
    json.dump(answers, open(work + "/tools/ref-%s-%s.json" % (kind, which), "w"), indent=1)
    if which == "2":
        a = json.load(open(work + "/tools/ref-%s-1.json" % kind))
        for k in a:
            if k.startswith("irq"):
                continue
            x, y = a[k], answers[k]
            if k == "cpus":
                m = lambda s: int(s.split()[2])
                same = x.split()[0] == y.split()[0] and abs(m(x) - m(y)) <= 0.05 * m(x)
            else:
                same = x == y
            if not same:
                sys.exit("GATE FAILS: %s differs between runs: %r %r" % (k, x, y))
    print("%s run %s passed: %d steps; %r %r irq %s->%s" % (kind, which, len(answers), answers.get("uname"),
          answers.get("cpus"), answers.get("irq1"), answers.get("irq2")))
    print("  seconds: boot %.1f, all steps %.1f, bigout %.1f, bigin %.1f" % (
        times["boot"], sum(times.values()), times.get("bigout", 0), times.get("bigin", 0)))

if __name__ == "__main__":
    main()
