#!/usr/bin/env python3
"""QEMU microvm. usage: dref.py WORK gate full|short
Both boots on a fresh image, with the host checks after each."""
import os, secrets, shutil, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dwork, hostdisk

BASE = "console=ttyS0 reboot=k panic=-1 acpi=off pci=off random.trust_cpu=on"

def qemu_argv(work, image, ro=False):
    return ["timeout", "-s", "KILL", "28", "qemu-system-x86_64", "-M", "microvm,acpi=off,isa-serial=on,rtc=on", "-enable-kvm", "-cpu", "host",
            "-m", "512", "-smp", "1", "-nodefaults", "-no-user-config", "-display", "none", "-serial", "stdio",
            "-no-reboot", "-device", "i8042", "-kernel", work + "/vmlinuz", "-initrd", work + "/initramfs.gz", "-append", BASE,
            "-drive", "id=d0,file=%s,format=raw,if=none%s" % (image, ",readonly=on" if ro else ""),
            "-device", "virtio-blk-device,drive=d0"]

def qemu_boot(work, image, kind, boot):
    nonce = secrets.token_hex(8)
    answers, code, err, out = dwork.run(qemu_argv(work, image), nonce, dwork.steps(kind, boot), 24)
    open(work + "/tools/qemu-%s-%d.log" % (kind, boot), "wb").write(out)
    if code != 0:
        raise dwork.Failed("QEMU exit %d %r" % (code, err[-300:]))
    want = (dwork.after_boot1 if boot == 1 else dwork.after_boot2)(kind)
    bad = hostdisk.verify(image, want)
    if bad:
        raise dwork.Failed("host check after boot %d: %s" % (boot, bad))
    return answers

def main():
    work, what, kind = sys.argv[1:4]
    image = work + "/tools/ref-%s.img" % kind
    try:
        hostdisk.make(image)
        for boot in (1, 2):
            qemu_boot(work, image, kind, boot)
            print("QEMU %s boot %d: workload and host checks passed" % (kind, boot))
    except dwork.Failed as e:
        sys.exit("GATE FAILS: %s" % e)

if __name__ == "__main__":
    main()
