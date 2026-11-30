#!/usr/bin/env python3
"""QEMU. usage: dkref.py WORK boot1|boot2|controls TAG [--fresh]
Works on WORK/ref-TAG.img (copied from disk.img with --fresh)."""
import json, os, secrets, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dkwork, dwork

BASE = "console=ttyS0 reboot=k panic=-1 acpi=off pci=off random.trust_cpu=on"

def fsck(image):
    r = subprocess.run(["e2fsck", "-fn", image], capture_output=True, text=True)
    return None if r.returncode == 0 else "e2fsck -fn exit %d: %s" % (r.returncode, (r.stdout + r.stderr)[-500:])

def fresh(work, image):
    subprocess.run(["cp", "--sparse=always", work + "/disk.img", image], check=True)

def qemu_argv(work, image, ram="2048"):
    # it stops itself: an outer time limit on this script cannot reach it
    return ["timeout", "-s", "KILL", "28", "unshare", "-n", "qemu-system-x86_64", "-M", "microvm,acpi=off,isa-serial=on,rtc=on", "-enable-kvm", "-cpu", "host",
            "-m", ram, "-smp", "1", "-nodefaults", "-no-user-config", "-nic", "none", "-display", "none", "-serial", "stdio",
            "-device", "i8042",  # microvm has none, and reboot=k resets through it
            "-no-reboot", "-kernel", work + "/vmlinuz", "-initrd", work + "/initramfs.gz", "-append", BASE,
            "-drive", "id=d0,file=%s,format=raw,if=none" % image, "-device", "virtio-blk-device,drive=d0"]

def todo_for(what):
    if what == "boot1":
        return dkwork.boot1() + dkwork.END
    if what == "controls":
        return dkwork.START + [dkwork.S("import", "docker import /image/rootfs.tar tiny:v1 >/dev/null && echo ok", "ok")] + dkwork.controls() + dkwork.END
    return dkwork.boot2() + dkwork.END

def main():
    work, what, tag = sys.argv[1:4]
    image = work + "/ref-%s.img" % tag
    if "--fresh" in sys.argv:
        fresh(work, image)
    todo = todo_for(what)
    nonce = secrets.token_hex(8)
    try:
        answers, code, err, out, times = dkwork.run(qemu_argv(work, image), nonce, todo, 22)
    except dwork.Failed as e:
        sys.exit("GATE FAILS %s: %s" % (what, e))
    open(work + "/tools/qemu-%s-%s.log" % (what, tag), "wb").write(out)
    bad = fsck(image)
    if code != 0 or bad:
        sys.exit("GATE FAILS %s: exit %d %r %s" % (what, code, err[-300:], bad))
    keep = {s[0]: answers[s[0]] for s in todo if s[3]}
    json.dump(keep, open(work + "/tools/ref-%s-%s.json" % (what, tag), "w"), indent=1)
    print("QEMU %s passed (%d steps), e2fsck clean" % (what, len(answers)))
    print("  seconds: total %.1f; %s" % (sum(times.values()), " ".join("%s=%.1f" % (k, v) for k, v in times.items() if v >= 0.5)))
    if what == "controls":
        for k, v in answers.items():
            if k.startswith("ctl-"):
                print("  %-20s without protection: %r" % (k, v))

if __name__ == "__main__":
    main()
