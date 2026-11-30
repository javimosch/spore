"""The serial test workload. It talks to a VM through the pipes of whatever
command it is given (QEMU or our supervisor), so both get the same test."""
import hashlib, os, random, select, signal, subprocess, time

class Failed(Exception):
    pass

def markers(nonce, kind):
    """Every end marker the workload will see, in order (for the supervisor)."""
    return ["READY"] + ["@%s E %s" % (nonce, s) for s in steps(kind)]

def steps(kind):
    shorts = ["s%d" % i for i in range(200 if kind == "full" else 100)]
    if kind == "full":
        return ["uname", "cpus", "sum", "irq1", "bigout", "bigin"] + shorts + ["irq2", "log"]
    return ["uname", "sum"] + shorts

def commands(kind):
    big = "awk 'BEGIN{for(i=0;i<%d;i++)printf \"%%063d\\n\",i}'"
    c = {"uname": "uname -r -m", "cpus": "nproc; grep MemTotal /proc/meminfo",
         "sum": big % 65536 + " | sha256sum", "irq1": "grep ttyS0 /proc/interrupts",
         "irq2": "grep ttyS0 /proc/interrupts", "bigout": big % 16384,
         "log": "dmesg | grep -i -E 'overrun|BUG:|Oops|nobody cared|Call Trace' | wc -l"}
    for i in range(200):
        c["s%d" % i] = "echo $((%d*%d+7))" % (i, i)
    return c

class VM:
    def __init__(self, argv, limit):
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0,
                                  start_new_session=True)
        self.buf = bytearray()
        self.seen = 0
        self.end = time.time() + limit

    def until(self, token):
        """Read until token appears after what was already consumed."""
        while True:
            i = self.buf.find(token, self.seen)
            if i >= 0:
                got = bytes(self.buf[self.seen:i])
                self.seen = i + len(token)
                return got
            left = self.end - time.time()
            if left <= 0:
                raise Failed("time limit waiting for %r; tail %r" % (token, bytes(self.buf[-600:])))
            if select.select([self.p.stdout], [], [], left)[0]:
                chunk = os.read(self.p.stdout.fileno(), 65536)
                if not chunk:
                    raise Failed("VM output ended waiting for %r; tail %r" % (token, bytes(self.buf[-900:])))
                self.buf += chunk

    def send(self, data):
        view = memoryview(data)
        while view:
            left = self.end - time.time()
            if left <= 0 or not select.select([], [self.p.stdin], [], left)[1]:
                raise Failed("time limit sending input")
            view = view[os.write(self.p.stdin.fileno(), view[:512]):]

def session(vm, nonce, kind):
    """One boot, from READY to the reboot command. Returns (answers, times)."""
    answers, times, start = {}, {}, time.time()
    vm.until(b"READY\n")
    times["boot"] = time.time() - start
    cmds = commands(kind)
    for step in steps(kind):
        t = time.time()
        # the marker is assembled by printf, so an echoed command cannot fake it
        begin = "printf '@%%s B %%s\\n' %s %s" % (nonce, step)
        finish = "printf '@%%s E %%s\\n' %s %s" % (nonce, step)
        data = None
        if step == "bigin":
            rnd = random.Random(nonce)
            data = "".join(rnd.choice("abcdefghijklmnopqrstuvwxyz0123456789 ") for _ in range(65536)).encode()
            vm.send(("stty raw -echo; %s; printf '@%%s GO\\n' %s; head -c 65536 | sha256sum; stty -raw -echo -onlcr; %s\n" % (begin, nonce, finish)).encode())
            vm.until(("@%s B %s\n" % (nonce, step)).encode())
            vm.until(("@%s GO" % nonce).encode())
            vm.send(data)
        else:
            vm.send(("%s; %s; %s\n" % (begin, cmds[step], finish)).encode())
            vm.until(("@%s B %s\n" % (nonce, step)).encode())
        got = vm.until(("@%s E %s" % (nonce, step)).encode()).replace(b"\r", b"")
        times[step] = time.time() - t
        check(step, got, answers, data)
    vm.send(b"reboot -f\n")
    return answers, times

def finish_vm(vm):
    try:
        out, err = vm.p.communicate(timeout=max(1, vm.end - time.time()))
    except subprocess.TimeoutExpired:
        raise Failed("the VM did not exit after reboot")
    vm.buf += out
    return vm.p.returncode, err, bytes(vm.buf)

def close(vm):
    """Kills the whole process group: under strace or timeout, killing only the
    child would leave the VM running and holding the disk's lock."""
    if vm.p.poll() is None:
        try:
            os.killpg(vm.p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        vm.p.wait()

def run(argv, nonce, kind, limit):
    """Returns (answers, times, exit code, stderr, output). Raises Failed."""
    vm = VM(argv, limit)
    try:
        answers, times = session(vm, nonce, kind)
        return (answers, times) + finish_vm(vm)
    finally:
        close(vm)

def check(step, got, answers, data):
    text = got.decode("latin-1").strip("\n")
    if step == "bigout":
        want = "".join("%063d\n" % i for i in range(16384)).encode()
        if got != want:
            raise Failed("large output differs: %d bytes, want %d" % (len(got), len(want)))
        answers[step] = hashlib.sha256(got).hexdigest()
    elif step == "bigin":
        want = hashlib.sha256(data).hexdigest()
        if want not in text:
            raise Failed("large input differs: guest said %r" % text[-200:])
        answers[step] = "match"
    elif step == "sum":
        want = hashlib.sha256("".join("%063d\n" % i for i in range(65536)).encode()).hexdigest()
        if want not in text:
            raise Failed("checksum differs: %r" % text[-200:])
        answers[step] = want
    elif step.startswith("s") and step[1:].isdigit():
        i = int(step[1:])
        if text != str(i * i + 7):
            raise Failed("short command %s answered %r" % (step, text))
        answers[step] = text
    elif step.startswith("irq"):
        f = text.split()
        if not f or f[0] != "4:":
            raise Failed("no serial interrupt line: %r" % text)
        answers[step] = int(f[1])
        if step == "irq2" and answers["irq2"] <= answers["irq1"]:
            raise Failed("serial interrupt count did not rise: %d to %d" % (answers["irq1"], answers["irq2"]))
    elif step == "log":
        if text.strip() != "0":
            raise Failed("the guest log has %s suspicious lines" % text)
        answers[step] = "0"
    else:
        if not text:
            raise Failed("empty answer for " + step)
        answers[step] = text
