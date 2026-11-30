"""The persistence workload, as steps any VM with a serial shell can run. It
uses workload.py's pipe driver, and the expected disk contents are computed here,
not taken from the guest."""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from workload import VM, Failed, close, finish_vm
import hostdisk
def lines(n):
    return "".join("%063d\n" % i for i in range(n)).encode()

def awk_lines(n):
    return "awk 'BEGIN{for(i=0;i<%d;i++)printf \"%%063d\\n\",i}'" % n

SIZES = {"full": dict(big=131072, small=200, gone=range(10, 20), over=100),
         "short": dict(big=16384, small=20, gone=range(10, 12), over=10)}

def after_boot1(kind):
    s = SIZES[kind]
    big = bytearray(lines(s["big"]))
    big[s["over"] * 4096:s["over"] * 4096 + 16384] = b"Z" * 16384
    want = {"seed.txt": hostdisk.SEED, "big.bin": bytes(big)}
    for i in range(s["small"]):
        if i not in s["gone"]:
            want["tree/a/b/f%d" % i] = ("file %d\n" % i).encode()
    return want

def after_boot2(kind):
    want = dict(after_boot1(kind))
    want["tree/a/b/f0"] += b"appended\n"
    want["new.txt"] = b"new in boot two\n"
    return want

def manifest_text(want):
    return "\n".join("%s  ./%s" % (hashlib.sha256(want[n]).hexdigest(), n) for n in sorted(want, key=lambda p: "./" + p))

MANIFEST = "(cd /mnt && find . -type f ! -path './lost+found*' | sort | xargs sha256sum)"
CLEAN_LOG = "dmesg | grep -i -E 'ext4-fs error|I/O error|BUG:|Oops|Call Trace' | wc -l"

def exactly(text):
    return lambda got: None if got == text else "answered %r, want %r" % (got[:700], text[:700])

def steps(kind, boot):
    """[(name, command, check)]; check(answer) returns None or a complaint."""
    s = SIZES[kind]
    mount = ("mount", "mount -t ext4 /dev/vda /mnt && echo ok", exactly("ok"))
    end = [("sync", "sync && echo ok", exactly("ok"))]
    bye = [("umount", "umount /mnt && echo ok", exactly("ok")), ("log", CLEAN_LOG, exactly("0"))]
    if boot == 1:
        gone = " ".join("/mnt/tree/a/b/f%d" % i for i in s["gone"])
        return [mount,
                ("seed", "cat /mnt/seed.txt", exactly(hostdisk.SEED.decode().strip())),
                ("big", awk_lines(s["big"]) + " > /mnt/big.bin && echo ok", exactly("ok")),
                ("many", "mkdir -p /mnt/tree/a/b && i=0; while [ $i -lt %d ]; do echo \"file $i\" > /mnt/tree/a/b/f$i || break; i=$((i+1)); done; echo $i" % s["small"], exactly(str(s["small"]))),
                ("overwrite", "awk 'BEGIN{for(i=0;i<16384;i++)printf \"Z\"}' > /tmp/z && dd if=/tmp/z of=/mnt/big.bin bs=4096 seek=%d conv=notrunc 2>/dev/null && echo ok" % s["over"], exactly("ok")),
                ("delete", "rm %s && echo ok" % gone, exactly("ok"))] + end + [
                ("manifest", MANIFEST, exactly(manifest_text(after_boot1(kind))))] + bye
    return [mount,
            ("manifest", MANIFEST, exactly(manifest_text(after_boot1(kind)))),
            ("absent", "ls /mnt/tree/a/b/f%d 2>/dev/null | wc -l" % s["gone"][0], exactly("0")),
            ("append", "echo appended >> /mnt/tree/a/b/f0 && echo 'new in boot two' > /mnt/new.txt && echo ok", exactly("ok"))] + end + [
            ("manifest2", MANIFEST, exactly(manifest_text(after_boot2(kind))))] + bye

def markers(nonce, todo):
    return ["READY"] + ["@%s E %s" % (nonce, s[0]) for s in todo]

def do_step(vm, nonce, step):
    name, command, check = step
    begin = "printf '@%%s B %%s\\n' %s %s" % (nonce, name)
    finish = "printf '@%%s E %%s\\n' %s %s" % (nonce, name)
    vm.send(("%s; %s; %s\n" % (begin, command, finish)).encode())
    vm.until(("@%s B %s\n" % (nonce, name)).encode())
    got = vm.until(("@%s E %s" % (nonce, name)).encode()).decode("latin-1").replace("\r", "").strip("\n")
    if check:
        wrong = check(got)
        if wrong:
            raise Failed("step %s %s" % (name, wrong))
    return got

def run(argv, nonce, todo, limit):
    """One boot: READY, the steps, reboot. Returns (answers, exit code, stderr, output)."""
    vm = VM(argv, limit)
    try:
        vm.until(b"READY\n")
        answers = {s[0]: do_step(vm, nonce, s) for s in todo}
        vm.send(b"reboot -f\n")
        return (answers,) + finish_vm(vm)
    finally:
        close(vm)
