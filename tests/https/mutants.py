#!/usr/bin/env python3
"""Planted bugs for the HTTPS checks; each must fail at its case.
usage: mutants.py WORK B NAME    NAME: insecure testca clock reset byte
B is the build directory; reset and byte build their own planted copy instead."""
import os, shutil, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
# name: (what, source edit or None, case, harness bug, words the failure holds)
BUGS = {
    "insecure": ("verification switched off in the client command", None, "verify", "insecure", ["FAIL verify: unknown authority"]),
    "testca": ("the test authority in the guest's system bundle", None, "verify", "", ["FAIL verify: with its system bundle"]),
    "clock": ("the guest's clock a year ahead", None, "verify", "clock", ["FAIL verify: the good server", "expired"]),
    "reset": ("spore turns a server reset into a clean end", ("src/relay.src", "        if payload == 1 {\n", "        if payload >= 1 {\n"), "cut", "", ["FAIL cut"]),
    "byte": ("spore changes one byte on the way to the guest", ("src/relay.src", "tcp_host_byte(c, i, byte_at(got, i))", "tcp_host_byte(c, i, byte_at(got, i) ^ bool_int(i == 1000))"), "bulk", "", ["FAIL bulk"]),
}

def main():
    work, built, name = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2]), sys.argv[3]
    what, edit, case, bug, words = BUGS[name]
    with tempfile.TemporaryDirectory() as d:
        build, used = built, work
        if edit:
            repo = d + "/repo"
            for part in ("src", "bridge", "tests", "tools"):
                shutil.copytree(root + "/" + part, repo + "/" + part, ignore=shutil.ignore_patterns("__pycache__"))
            for part in ("bridge.h", "build.sh"):
                shutil.copy2(root + "/" + part, repo + "/" + part)
            f, old, new = edit
            s = open(repo + "/" + f).read()
            if s.count(old) != 1:
                sys.exit("planting text found %d times in %s" % (s.count(old), f))
            if "bool_int" in new:
                s += "\nfunc bool_int(b) (n) {\n    n = 0\n    if b { n = 1 }\n}\n"
            open(repo + "/" + f, "w").write(s.replace(old, new))
            b = subprocess.run(["./build.sh", d + "/out"], cwd=repo, capture_output=True, text=True, timeout=22)
            if b.returncode:
                sys.exit("did not build: " + b.stderr[-500:])
            build = d + "/out"
        if name == "testca":
            used = d + "/work"
            os.makedirs(used)
            os.symlink(work + "/tcp", used + "/tcp")
            subprocess.run([here + "/mkguest.sh", used, "plant-test-ca"], check=True, capture_output=True, timeout=20)
        r = subprocess.run([sys.executable, "-B", here + "/run.py", used, build, case] + ([bug] if bug else []), capture_output=True, text=True, timeout=24)
        text = " ".join((r.stdout + r.stderr).split())
        ok = r.returncode != 0 and all(w in text for w in words)
        print("%-7s %s: %s" % ("caught" if ok else "MISSED", what, text[:260]))
        sys.exit(0 if ok else 1)

main()
