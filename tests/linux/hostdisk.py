"""Disk images, made and checked on the host without trusting the guest."""
import hashlib, os, shutil, subprocess, tempfile

SIZE = 64 * 1048576
SEED = b"the host wrote this before the guest ever ran\n"

def make(path, size=SIZE, files={"seed.txt": SEED}):
    with tempfile.TemporaryDirectory() as d:
        for name, data in files.items():
            open(os.path.join(d, name), "wb").write(data)
        with open(path, "wb") as f:
            f.truncate(size)
        subprocess.run(["mkfs.ext4", "-q", "-F", "-E", "lazy_itable_init=0,lazy_journal_init=0",
                        "-d", d, path], check=True, capture_output=True)

def fsck(path):
    """Read only check. Returns (exit code, output)."""
    r = subprocess.run(["e2fsck", "-fn", path], capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def files(path):
    """{relative path: bytes} as debugfs reads them out of the image."""
    with tempfile.TemporaryDirectory() as d:
        subprocess.run(["debugfs", "-R", "rdump / " + d, path], check=True, capture_output=True)
        got = {}
        for root, dirs, names in os.walk(d):
            if os.path.relpath(root, d).startswith("lost+found"):
                continue
            for n in names:
                p = os.path.join(root, n)
                got[os.path.relpath(p, d)] = open(p, "rb").read()
        return got

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1048576), b""):
            h.update(block)
    return h.hexdigest()

def verify(path, want):
    """None, or why the image does not hold exactly these files, cleanly."""
    code, out = fsck(path)
    if code != 0:
        return "e2fsck -fn exit %d: %s" % (code, out[-600:])
    got = files(path)
    if set(got) != set(want):
        return "file list differs: missing %s, extra %s" % (sorted(set(want) - set(got))[:5], sorted(set(got) - set(want))[:5])
    for n in want:
        if got[n] != want[n]:
            return "contents differ in %s: %d bytes, want %d" % (n, len(got[n]), len(want[n]))
    if os.path.getsize(path) != SIZE:
        return "image size changed"
    return None
