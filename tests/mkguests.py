#!/usr/bin/env python3
"""mkguests.py OUTDIR: assemble the test guests and wrap each as a bzImage."""
import glob, os, struct, subprocess, sys

def wrap(code):
    code += b"\0" * (-len(code) % 16)
    h = bytearray(1024)  # setup_sects = 1: the guest starts at byte 1024
    h[0x1f1] = 1
    struct.pack_into("<I", h, 0x1f4, len(code) // 16)
    struct.pack_into("<H", h, 0x1fe, 0xAA55)
    h[0x200], h[0x201] = 0xEB, 0x6A  # header ends at 0x202 + 0x6a
    h[0x202:0x206] = b"HdrS"
    struct.pack_into("<H", h, 0x206, 0x020F)
    h[0x211] = 1
    struct.pack_into("<I", h, 0x22c, 0x7FFFFFFF)
    struct.pack_into("<I", h, 0x238, 2047)
    struct.pack_into("<Q", h, 0x258, 0x100000)
    struct.pack_into("<I", h, 0x260, 0x100000)
    return bytes(h) + code

tests = os.path.dirname(os.path.abspath(__file__))
# (sources, output directory): the network card's guest, then the serial and disk ones
for sub in ("", "serial", "disk"):
    out, here = os.path.join(sys.argv[1], sub), os.path.join(tests, sub, "guests")
    os.makedirs(out, exist_ok=True)
    for s in sorted(glob.glob(here + "/*.s")):
        n = os.path.basename(s)[:-2]
        if n == "common":
            continue
        o = "%s/%s.o" % (out, n)
        subprocess.run(["as", "--32", "-I", here, s, "-o", o], check=True)
        # .bss is made part of the image so that it is there and zero
        subprocess.run(["ld", "-m", "elf_i386", "-Ttext", "0x100000", "-e", "_start", o, "-o", o + ".elf"], check=True)
        subprocess.run(["objcopy", "-O", "binary", "--set-section-flags", ".bss=alloc,load,contents", o + ".elf", out + "/" + n + ".bin"], check=True)
        open(out + "/" + n + ".img", "wb").write(wrap(open(out + "/" + n + ".bin", "rb").read()))
        os.remove(o); os.remove(o + ".elf"); os.remove(out + "/" + n + ".bin")
