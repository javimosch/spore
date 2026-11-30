"""The container workload as shell steps, and the controls that must FAIL when a
protection is removed. A step is (name, command, check, keep) where keep=True
means the answer is compared between QEMU and the supervisor."""
import hashlib, os, select, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../linux"))
import dwork

DOCKERD = "dockerd --storage-driver=overlay2 --bridge=none --iptables=false --ip6tables=false --userland-proxy=false >/var/log/dockerd.log 2>&1 &"
R = "docker run --rm --network none"

def lines(*items):
    return "\n".join(items)

def exactly(text):
    return dwork.exactly(text)

def S(name, command, want, keep=True):
    return (name, command, exactly(want) if isinstance(want, str) else want, keep)

def anything(got):
    return None if got else "empty answer"

def clock(got):
    if not got.isdigit() or abs(int(got) - time.time()) > 300:
        return "guest clock %r, host %d" % (got, time.time())

START = [S("start", DOCKERD + " i=0; until docker info >/dev/null 2>&1; do sleep 0.3; i=$((i+1)); if [ $i -gt 60 ]; then break; fi; done; docker info >/dev/null 2>&1 && echo up || tail -n 15 /var/log/dockerd.log", "up")]

# each isolation / limit probe: (name, docker options, command, protected answer,
# options that remove the protection, how the unprotected answer must differ)
PROBES = [
    ("pid1", "", "sh -c 'echo $$; cat /proc/[0-9]*/comm 2>/dev/null | grep -c \"^dockerd$\"'", lines("1", "0"), "--pid host"),
    ("rootfs", "", "sh -c 'cat /guest-marker 2>/dev/null || echo absent'", "absent", "-v /guest-marker:/guest-marker:ro"),
    ("hostname", "", "sh -c '[ \"$(hostname)\" = guesthost ] && echo same-as-guest || echo own'", "own", "--uts host"),
    ("netns", "", "readlink-and-list", lines("own-netns", "lo"), "--network host"),
    ("new-netns", "", "sh -c 'unshare -n true 2>/dev/null && echo allowed || echo denied'", "denied", "--cap-add SYS_ADMIN"),
    ("seccomp-userns", "", "sh -c 'unshare -U true 2>/dev/null && echo allowed || echo denied'", "denied", "--security-opt seccomp=unconfined"),
    ("pids-limit", "--pids-limit 8", "sh -c 'echo begun; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do sleep 1 & done; echo all-started' 2>/dev/null | grep -x -E 'begun|all-started'", "begun", "--pids-limit -1"),
    ("apparmor", "", "cat /proc/self/attr/current", "docker-default (enforce)", "--security-opt apparmor=unconfined"),
    ("seccomp-mode", "", "sh -c 'grep -E \"^Seccomp:\" /proc/self/status | tr -d \"[:space:]\"; echo'", "Seccomp:2", "--security-opt seccomp=unconfined"),
    ("read-only", "--read-only", "sh -c '(echo x > /f) 2>/dev/null && echo wrote || echo refused'", "refused", "--read-only=false"),
]

def probe_command(options, command, network="none"):
    net = "" if "--network" in options else "--network %s " % network
    if command == "readlink-and-list":
        # compare the container's network namespace with the guest's own
        return ("out=$(docker run --rm %s%s tiny:v1 sh -c 'readlink /proc/self/ns/net; ls /sys/class/net'); "
                "if [ \"$(echo \"$out\" | head -n 1)\" = \"$(readlink /proc/self/ns/net)\" ]; then echo guest-netns; else echo own-netns; fi; "
                "echo \"$out\" | tail -n +2") % (net, options)
    return "docker run --rm %s%s tiny:v1 %s" % (net, options, command)

OOM = "docker run --name oom %s --network none tiny:v1 sh -c 'x=aaaaaaaa; while [ ${#x} -lt 33554432 ]; do x=$x$x; done' 2>/dev/null; echo $?; docker inspect -f '{{.State.OOMKilled}}' oom; docker rm oom >/dev/null"

def boot1():
    big = hashlib.sha256("".join("%063d\n" % i for i in range(16384)).encode()).hexdigest()
    todo = START + [
        S("info", "docker info -f '{{.Driver}} {{.CgroupVersion}} {{.CgroupDriver}}'; docker info -f '{{range .SecurityOptions}}{{println .}}{{end}}' | grep . | sort", lines("overlay2 2 cgroupfs", "name=apparmor", "name=cgroupns", "name=seccomp,profile=builtin")),
        S("clock", "date +%s", clock, keep=False),
        S("import", "docker import /image/rootfs.tar tiny:v1 >/dev/null && docker images --format '{{.Repository}}:{{.Tag}}'", "tiny:v1"),
        S("image-id", "docker image inspect -f '{{.Id}}' tiny:v1 | tee /image/id", anything, keep=False),
        S("run", R + " tiny:v1 echo hello from a container", "hello from a container"),
        S("exit-code", R + " tiny:v1 sh -c 'exit 7'; echo $?", "7"),
        S("stdin", "echo ping-through | docker run --rm -i --network none tiny:v1 cat", "ping-through"),
        S("big-output", R + " tiny:v1 awk 'BEGIN{for(i=0;i<16384;i++)printf \"%063d\\n\",i}' | sha256sum", big + "  -"),
        S("detached", "docker run -d --name d1 --network none tiny:v1 sh -c 'echo started; sleep 300' >/dev/null && docker ps --format '{{.Names}} {{.State}}' && docker logs d1 && docker stop -t 1 d1 && docker rm d1", lines("d1 running", "started", "d1", "d1")),
        S("keep", "docker run --name kept -v vol1:/data --network none tiny:v1 sh -c 'echo in-volume > /data/v; echo in-layer > /layer' && echo ok", "ok"),
    ]
    todo += [S("iso-" + p[0], probe_command(p[1], p[2]), p[3]) for p in PROBES]
    todo += [S("memory-limit", OOM % "--memory 24m --memory-swap 24m", lines("137", "true"))]
    return todo

def controls():
    """Same probes with the protection removed: each must now give another answer."""
    def different(protected):
        def check(got):
            if got == protected:
                return "still answers %r without the protection: the check cannot fail" % got
            if "docker:" in got or "Error" in got or not got:
                return "the unprotected container did not run: %r" % got[:300]
        return check
    todo = [("ctl-" + p[0], probe_command(p[4], p[2]), different(p[3]), True) for p in PROBES]
    todo.append(("ctl-memory-limit", OOM % "", different(lines("137", "true")), True))
    return todo

def boot2():
    return START + [
        S("same-image", "[ \"$(docker image inspect -f '{{.Id}}' tiny:v1)\" = \"$(cat /image/id)\" ] && echo same", "same"),
        S("kept", "docker ps -a --filter name=kept --format '{{.Names}} {{.State}}'", "kept exited"),
        S("volume", R + " -v vol1:/data tiny:v1 cat /data/v", "in-volume"),
        S("layer", "docker cp kept:/layer /tmp/layer 2>/dev/null && cat /tmp/layer", "in-layer"),
        S("run-again", R + " tiny:v1 echo after the reboot", "after the reboot"),
    ]

# the kernel prints a call trace when the memory limit kills a process: expected
END = [S("log", "dmesg | grep -c -E 'BUG:|Oops|I/O error|EXT4-fs error'", "0"),
       S("stop", "kill $(cat /var/run/docker.pid) && i=0; while pidof dockerd >/dev/null 2>&1 || pidof containerd >/dev/null 2>&1; do sleep 0.2; i=$((i+1)); [ $i -gt 50 ] && break; done; sync && echo stopped", "stopped"),
       S("remount", "mount -o remount,ro / && echo ro", "ro")]

def finish(vm, wait=8):
    """Wait for the VM to exit, keeping everything it prints: if it does not,
    the console after the reboot command is the evidence."""
    end = min(vm.end, time.time() + wait)
    while time.time() < end:
        if select.select([vm.p.stdout], [], [], max(0, end - time.time()))[0]:
            chunk = os.read(vm.p.stdout.fileno(), 65536)
            if not chunk:
                code = vm.p.wait(timeout=3)
                return code, vm.p.stderr.read(), bytes(vm.buf)
            vm.buf += chunk
    raise dwork.Failed("the VM did not exit within %d s of the reboot command; console since then: %r" % (wait, bytes(vm.buf[vm.seen:])[-1500:]))

def run(argv, nonce, todo, limit, report=None):
    """One boot. Returns (answers, exit code, stderr, output, seconds per step)."""
    vm = dwork.VM(argv, limit)
    times, start = {}, time.time()
    try:
        vm.until(b"READY\n")
        times["boot"] = time.time() - start
        boot_log = bytes(vm.buf)
        answers = {}
        for step in todo:
            t = time.time()
            try:
                answers[step[0]] = dwork.do_step(vm, nonce, step[:3])
            except dwork.Failed as e:
                raise dwork.Failed("%s\n  seconds so far: %s" % (e, {k: round(v, 1) for k, v in times.items()}))
            times[step[0]] = time.time() - t
        vm.send(b"reboot -f\n")
        code, err, out = finish(vm)
        return answers, code, err, out, times
    finally:
        dwork.close(vm)
