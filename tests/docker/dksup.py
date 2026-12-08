#!/usr/bin/env python3
"""The same workload under our supervisor (run without --net).
usage: dksup.py WORK SUPDIR boot1|boot2|controls TAG [--fresh]
       dksup.py WORK SUPDIR cross ours-qemu|qemu-ours boot1|boot2"""
import json, os, re, secrets, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dkwork, dkref, dwork

CMDLINE = dkref.BASE + " virtio_mmio.device=4K@0xd0000000:5"

def argv_for(work, sup, d, nonce, todo, image, ram="2048", extra=[], timeout_ms="24000", wrap=[]):
    open(d + "/expect", "w").write("\n".join(dwork.markers(nonce, todo)) + "\n")
    return wrap + [sup + "/spore", work + "/vmlinuz", "--initrd", work + "/initramfs.gz", "--cmdline", CMDLINE, "--ram-mib", ram,
                   "--disk", image, "--report", d + "/report.json", "--expect-file", d + "/expect", "--timeout-ms", timeout_ms] + extra

def boot(work, sup, image, todo, tag, wrap=[]):
    """One boot that must succeed, with a clean filesystem afterwards."""
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        try:
            answers, code, err, out, times = dkwork.run(argv_for(work, sup, d, nonce, todo, image, wrap=wrap), nonce, todo, 26)
        except dwork.Failed as e:
            rep = open(d + "/report.json").read() if os.path.exists(d + "/report.json") else "(no report)"
            raise dwork.Failed("%s\nreport: %s" % (e, rep))
        open(work + "/tools/sup-%s.log" % tag, "wb").write(out)
        rep = json.load(open(d + "/report.json"))
    if code != 0 or rep["status"] != "ok":
        raise dwork.Failed("exit %d %r %r" % (code, rep, err[-300:]))
    bad = dkref.fsck(image)
    if bad:
        raise dwork.Failed(bad)
    if rep["net_from_guest"] or rep["net_irqs"] or rep["disk_io_errors"] or rep["disk_bad_access"] or rep["disk_refused"]:
        raise dwork.Failed("unexpected device activity: %r" % rep)
    with open(work + "/tools/ports.txt", "a") as f:
        f.write(rep["unknown_ports"] + "\n")
    return answers, rep, times

def compare(work, what, todo, answers):
    """The answers marked as comparable must equal QEMU's."""
    ref = json.load(open(work + "/tools/ref-%s-%s.json" % (what, "c" if what == "controls" else "A")))
    kept = {s[0]: answers[s[0]] for s in todo if s[3]}
    if set(ref) != set(kept):
        raise dwork.Failed("different steps than QEMU")
    for k in ref:
        a, b = ref[k], kept[k]
        if k == "ctl-pid1":                       # a process number: only its shape is comparable
            a, b = a.split()[1:], b.split()[1:]
        if a != b:
            raise dwork.Failed("%s differs from QEMU: %r vs %r" % (k, kept[k], ref[k]))
    return len(ref)

NET_CALLS = "socket,socketpair,connect,bind,listen,accept,accept4,sendto,sendmsg,sendmmsg,recvfrom,recvmsg,recvmmsg"

def nonet(work, sup):
    image, log = work + "/sup-nonet.img", work + "/tools/nonet.trace"
    dkref.fresh(work, image)
    todo = dkwork.boot1() + [dkwork.S("guest-interfaces", "ls /sys/class/net; docker network ls --format '{{.Name}}' | sort", dkwork.lines("lo", "host", "none"))] + dkwork.END
    answers, rep, _ = boot(work, sup, image, todo, "nonet", wrap=["strace", "-f", "--seccomp-bpf", "-o", log, "-e", "trace=" + NET_CALLS + ",openat,open"])
    lines = open(log).read().splitlines()
    calls = [l for l in lines if re.match(r"\d+\s+(%s)\(" % NET_CALLS.replace(",", "|"), l)]
    opens = [l for l in lines if re.match(r"\d+\s+open(at)?\(", l)]
    if calls or any("/dev/net" in l for l in opens) or not any("/dev/kvm" in l for l in opens):
        raise dwork.Failed("network calls %r, opens %d" % (calls[:4], len(opens)))
    print("PASS no network: full boot, 0 network system calls and no /dev/net open (%d opens traced, /dev/kvm among them);" % len(opens))
    print("  guest interfaces and docker networks: %r; card frames %d" % (answers["guest-interfaces"], rep["net_from_guest"]))

def rounds(work, sup, n):
    first = dkwork.START + [dkwork.S(*x) for x in (
        ("info", "docker info -f '{{.Driver}} {{.CgroupVersion}}'", "overlay2 2"),
        ("import", "docker import /image/rootfs.tar tiny:v1 >/dev/null && docker image inspect -f '{{.Id}}' tiny:v1 > /image/id && echo ok", "ok"),
        ("run", dkwork.R + " tiny:v1 echo round", "round"),
        ("exit-code", dkwork.R + " tiny:v1 sh -c 'exit 7'; echo $?", "7"),
        ("memory-limit", dkwork.OOM % "--memory 24m --memory-swap 24m", "137\ntrue"))] + dkwork.END
    second = dkwork.START + [dkwork.boot2()[len(dkwork.START)], dkwork.boot2()[-1]] + dkwork.END
    failures = []
    for i in range(n):
        image = work + "/round-%d.img" % os.getpid()
        try:
            dkref.fresh(work, image)
            boot(work, sup, image, first, "round-%d" % os.getpid())
            boot(work, sup, image, second, "round-%d" % os.getpid())
        except dwork.Failed as e:
            failures.append("round %d: %s" % (i, str(e)[:600]))
        finally:
            if os.path.exists(image):
                os.remove(image)
    print("rounds: %d of %d passed" % (n - len(failures), n))
    for f in failures:
        print("  " + f)
    if failures:
        sys.exit(1)

def attempt(work, sup, image, todo, ram="2048", timeout_ms="24000", limit=22):
    """A boot that is expected to fail. Returns (what the test saw, the
    supervisor's report or None, console output)."""
    with tempfile.TemporaryDirectory() as d:
        nonce = secrets.token_hex(8)
        vm_box, real = [], dwork.VM
        class Seen(real):
            def __init__(self, *a):
                super().__init__(*a)
                vm_box.append(self)
        dwork.VM = Seen
        try:
            dkwork.run(argv_for(work, sup, d, nonce, todo, image, ram=ram, timeout_ms=timeout_ms), nonce, todo, limit)
            why = None
        except dwork.Failed as e:
            why = str(e)
        finally:
            dwork.VM = real
        # under --isolate the report is created empty before the run (to be
        # bound into the jail): a run stopped early leaves it empty, not absent
        path = d + "/report.json"
        rep = json.load(open(path)) if os.path.exists(path) and os.path.getsize(path) > 0 else None
    return why, rep, bytes(vm_box[0].buf)

def debugfs(image, command):
    r = subprocess.run(["debugfs", "-w", "-R", command, image], capture_output=True, text=True)
    if r.returncode != 0:
        raise dwork.Failed("debugfs %s: %s" % (command, r.stderr))

def verdict(name, why, rep, out, words, booted=True):
    """A failure counts only for the stated reason, in a guest that really ran."""
    if why is None:
        raise dwork.Failed("%s: the workload PASSED" % name)
    early = [l for l in out.decode("latin-1").splitlines() if l.startswith("OVERLAY-NOT-LOADED")]
    seen = why.replace("\\n", "\n").replace("\\\"", '"') + " " + " ".join(early) + " " + json.dumps(rep)
    if booted and b"READY\n" not in out:
        raise dwork.Failed("%s: the guest never became ready: %s" % (name, why[:500]))
    missing = [w for w in words if w.lower() not in seen.lower()]
    if missing:
        raise dwork.Failed("%s: failed, but without %r: %s" % (name, missing, why[:900]))
    first = why.split("\n")[0]
    print("PASS %s: failed as required (%s): %s" % (name, ", ".join(words), " ".join(first.split())[:330]))

def failure(work, sup, name):
    image = work + "/fail-%s.img" % name
    if name != "recover":
        dkref.fresh(work, image)
    start_log = [dkwork.S("start", dkwork.DOCKERD + " sleep 6; docker info >/dev/null 2>&1 && echo up || grep -i -E 'overlay|containerd|error|fail' /var/log/dockerd.log | tail -n 4 | cut -c1-260", "up")]
    imp = dkwork.S("import", "docker import /image/rootfs.tar tiny:v1 2>&1 | tail -n 1 | cut -c1-300", lambda got: None if got.startswith("sha256:") else "import said %r" % got)
    if name == "no-overlay-module":
        debugfs(image, "rm /lib/modules/overlay.ko.zst")
        why, rep, out = attempt(work, sup, image, start_log)
        verdict(name, why, rep, out, ["OVERLAY-NOT-LOADED", "overlay", "step start"])
    elif name == "docker-cannot-start":
        debugfs(image, "rm /usr/bin/containerd")
        why, rep, out = attempt(work, sup, image, start_log)
        verdict(name, why, rep, out, ['"containerd": executable file not found', "step start"])
    elif name in ("too-little-memory", "enough-memory"):
        # At 112 MiB the guest stalls: it ends at the deadline and nothing says
        # why. That memory is the cause rests on the control: the same steps at
        # 128 MiB work, and memory is the only difference.
        low = "112" if name == "too-little-memory" else "128"
        both = dkwork.S("run", "docker import /image/rootfs.tar tiny:v1 >/dev/null 2>&1; " + dkwork.R + " tiny:v1 echo hello 2>&1 | tail -n 1", "hello")
        why, rep, out = attempt(work, sup, image, dkwork.START + [both], ram=low, timeout_ms="12000", limit=14)
        if name == "enough-memory":
            if why is not None or b"hello" not in out:
                raise dwork.Failed("control: %s MiB did not run a container: %s" % (low, why and why[:400]))
            print("PASS control: with 128 MiB the same steps run a container")
        else:
            if why is None or b"READY\n" not in out or not rep or rep["status"] != "timeout" or b"\nhello" in out:
                raise dwork.Failed("too little memory: %r %r" % (why and why[:400], rep and rep["status"]))
            print("PASS too-little-memory: 112 MiB never ran the container; ended as 'timeout' (%s), no cause reported" % rep["detail"])
    elif name == "disk-full":
        fill = dkwork.S("fill", "dd if=/dev/zero of=/filler bs=1M 2>/dev/null; df / | tail -n 1 | awk '{print $4}'", "0")
        why, rep, out = attempt(work, sup, image, dkwork.START + [fill, imp])
        verdict(name, why, rep, out, ["step import", "no space left"])
    elif name == "damaged-data":
        todo = dkwork.START + [imp] + dkwork.END
        boot(work, sup, image, todo, "damage")
        junk = work + "/tools/junk"
        open(junk, "w").write("this is not what docker wrote\n")
        path = "/var/lib/docker/image/overlay2/repositories.json"
        debugfs(image, "rm " + path)
        debugfs(image, "write %s %s" % (junk, path))
        why, rep, out = attempt(work, sup, image, start_log + [dkwork.boot2()[-1]])
        verdict(name, why, rep, out, ["reference store repository", "invalid character", "step start"])
    elif name == "deadline-with-container":
        running = [dkwork.S("detached", "docker run -d --name long --network none tiny:v1 sleep 300 >/dev/null && sync && echo running", "running"),
                   dkwork.S("wait", dkwork.R + " tiny:v1 sleep 300", "never")]
        why, rep, out = attempt(work, sup, image, dkwork.START + [imp] + running, timeout_ms="10000")
        if not rep or rep["status"] != "timeout" or "E detached" not in out.decode("latin-1"):
            raise dwork.Failed("deadline: %r %r" % (why and why[:400], rep))
        verdict(name, why, rep, out, ["timeout", "deadline"])
        return                                    # the disk is kept for "recover"
    elif name == "recover":
        image = work + "/fail-deadline-with-container.img"
        after = dkwork.START + [dkwork.S("image", "docker images --format '{{.Repository}}:{{.Tag}}'", "tiny:v1"),
                                dkwork.S("container", "docker ps -a --filter name=long --format '{{.Names}} {{.State}}'", "long exited"),
                                dkwork.S("run", dkwork.R + " tiny:v1 echo recovered", "recovered")] + dkwork.END
        boot(work, sup, image, after, "recovered")
        print("PASS after the deadline, next boot: journal recovered, image and container record there, a new container runs, e2fsck clean")
    else:
        raise dwork.Failed("unknown failure case")
    os.remove(image)

def main():
    work, sup, what = sys.argv[1:4]
    try:
        if what == "cross":
            way, which = sys.argv[4], sys.argv[5]
            image = work + "/cross-%s.img" % way
            ours = (way == "ours-qemu") == (which == "boot1")
            if which == "boot1":
                dkref.fresh(work, image)
            todo = dkref.todo_for(which)
            if ours:
                boot(work, sup, image, todo, "cross-" + which)
            else:
                nonce = secrets.token_hex(8)
                _, code, err, _, _ = dkwork.run(dkref.qemu_argv(work, image), nonce, todo, 26)
                if code != 0 or dkref.fsck(image):
                    raise dwork.Failed("QEMU exit %d %s" % (code, dkref.fsck(image)))
            print("PASS cross %s: %s under %s, e2fsck clean" % (way, which, "our supervisor" if ours else "QEMU"))
            return
        if what == "nonet":
            return nonet(work, sup)
        if what == "rounds":
            return rounds(work, sup, int(sys.argv[4]))
        if what == "fail":
            return failure(work, sup, sys.argv[4])
        tag = sys.argv[4]
        image = work + "/sup-%s.img" % tag
        if "--fresh" in sys.argv:
            dkref.fresh(work, image)
        todo = dkref.todo_for(what)
        answers, rep, times = boot(work, sup, image, todo, what + "-" + tag)
        n = compare(work, what, todo, answers)
        print("PASS supervisor %s: %d steps, %d compared answers equal to QEMU's, e2fsck clean" % (what, len(answers), n))
        print("  disk: %d reads, %d writes, %d flushes; unknown ports: %s" % (rep["disk_reads"], rep["disk_writes"], rep["disk_flushes"], rep["unknown_ports"]))
        print("  seconds (not a benchmark): total %.1f; %s" % (sum(times.values()), " ".join("%s=%.1f" % (k, v) for k, v in times.items() if v >= 0.5)))
    except dwork.Failed as e:
        sys.exit("FAIL %s: %s" % (what, str(e)[:1800]))

if __name__ == "__main__":
    main()
