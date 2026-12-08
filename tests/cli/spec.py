#!/usr/bin/env python3
"""The command line against cli-output-spec and cli-guide-spec, for what
cli-spec-conformance does not look at: nothing parsed is missing from help-json
or the guide, every failure is one typed line, and what is documented is true.
usage: spec.py BUILD [static|errors|guide]     errors needs /dev/kvm"""
import json, os, re, shlex, subprocess, sys, tempfile

here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))

def die(why):
    sys.exit("FAIL spec: " + why)

def spore(args, wrap=[]):
    r = subprocess.run(wrap + [build + "/spore"] + args, capture_output=True, stdin=subprocess.DEVNULL, timeout=20)
    return r.returncode, r.stdout, r.stderr.decode("utf-8", "replace")

def about(*args):
    code, out, err = spore(list(args))
    if code != 0 or err:
        die("%r: exit %d, stderr %r" % (args, code, err[:200]))
    return out.decode()

def source(name):
    return open(root + "/src/" + name).read()

def parser_flags():
    """every flag the program compares its arguments with"""
    main, cli = source("main.src"), source("cli.src")
    found = set(re.findall(r'a\[[a-z]\] [!=]= "(--?[a-z0-9-]+)"', main + cli))
    found |= set(re.findall(r's == "(--?[a-z0-9-]+)"', cli))
    found |= set(re.findall(r'name == "(--?[a-z0-9-]+)"', cli))
    return found

def static():
    hj = json.loads(about("help-json"))
    guide = json.loads(about("guide"))
    listed = {u.split()[0] for c in hj["commands"].values() for u in c["flags"]} | {u.split()[0] for u in hj["global_flags"]}
    parsed = parser_flags() - {"-y", "-h"}
    in_guide = " ".join(sum(guide["commands"].values(), []))
    human = about("guide", "--human")
    helptext = about("help")
    missing = [(f, w) for f in sorted(parsed) for w, text in (("help-json", listed), ("guide", in_guide), ("guide --human", human), ("help", helptext))
               if (f not in text if w == "help-json" else not re.search(re.escape(f) + r"(?![a-z0-9-])", text))]
    if missing:
        die("parsed but not documented: %r" % missing[:6])
    if listed - parsed:
        die("documented but not parsed: %r" % sorted(listed - parsed))
    if len(parsed) < 25:
        die("the search for parsed flags found only %d" % len(parsed))
    for command in hj["commands"]:
        if command != "run" and "spore " + command not in in_guide:
            die("command %s is not in the guide" % command)
    # every status the program can end with has its own row, in help-json too
    text = "".join(source(f) for f in os.listdir(root + "/src"))
    statuses = set(re.findall(r'refuse\([a-z]+, "([a-z_0-9]+)"', text)) | set(re.findall(r'\.status = "([a-z_0-9]+)"', text)) \
        | set(re.findall(r'blank\("([a-z_0-9]+)"', text)) | set(re.findall(r'\bstatus = "([a-z_0-9]+)"', text)) | set(re.findall(r'class = "([a-z_]+)"', text))
    rows = [l.split("|") for l in re.findall(r't = append\(t, "(\d+\|[a-z_]+\|(?:true|false)\|[^"]*)"\)', source("cli.src"))]
    known = {r[3] for r in rows}
    # "reboot" never leaves vmm.src: verdict() turns it into ok or guest_error
    if statuses - known - {"ok", "reboot"} or len(statuses) < 15:
        die("statuses without an exit code: %r (found %d)" % (sorted(statuses - known - {"ok"}), len(statuses)))
    codes = {r[0] for r in rows}
    if set(hj["exit_codes"]) != codes | {"0"} or len(codes) != len(rows):
        die("exit codes in help-json and the table differ, or one is used twice")
    for r in rows:
        if not 80 <= int(r[0]) <= 119 or (r[2] == "true") != (100 <= int(r[0]) <= 109):
            die("exit row %r breaks the ranges or the recoverable rule" % r[:3])
        if "- %s `%s`" % (r[0], r[1]) not in human:
            die("exit %s is not in guide --human" % r[0])
    for key in ("help-json", "guide", "version"):
        if key not in hj["commands"]:
            die("%s is not in help-json" % key)
    print("ok static: %d flags in the parser, help-json, guide, guide --human and help; %d statuses, %d exit codes" % (len(parsed), len(statuses), len(codes)))

def error_line(code, out, err, what):
    """one line on stderr, matching error.schema.json, nothing on stdout"""
    lines = err.split("\n")
    if len(lines) != 2 or lines[1]:
        die("%s: stderr is not one line: %r" % (what, err[:300]))
    try:
        e = json.loads(lines[0])
    except ValueError:
        die("%s: stderr is not JSON: %r" % (what, lines[0][:200]))
    b = e.get("error", {})
    if set(e) != {"ok", "error"} or e["ok"] is not False or not {"code", "type", "message", "recoverable"} <= set(b) <= {"code", "type", "message", "recoverable", "suggestions"}:
        die("%s: fields %r" % (what, e))
    if b["code"] != code or not 80 <= code <= 119 or not re.fullmatch(r"[a-z][a-z_]*", b["type"]) or not isinstance(b["message"], str) \
            or b["recoverable"] != (100 <= code <= 109) or not b["suggestions"] or not all(isinstance(s, str) for s in b["suggestions"]):
        die("%s: exit %d, body %r" % (what, code, b))
    return b

def errors():
    with tempfile.TemporaryDirectory() as d:
        rep = d + "/r.json"
        g = lambda n: build + "/guests/serial/%s.img" % n
        run = lambda guest, *more: [g(guest), "--report", rep, "--ram-mib", "64"] + list(more)
        open(d + "/expect", "w").write("PASS\n")
        junk = d + "/junk"
        open(junk, "wb").write(b"x" * 4096)
        # (what, arguments, exit, type, the guest writes to stdout)
        cases = [
            ("no arguments", [], 82, "missing_argument"), ("unknown command", ["__no_such_command__"], 80, "invalid_argument"),
            ("unknown switch first", ["--bogus"], 80, "invalid_argument"), ("extra argument to version", ["version", "x"], 80, "invalid_argument"),
            ("no --report", [g("regs")], 82, "missing_argument"), ("unknown flag, no report", [g("regs"), "--nope", "1"], 80, "invalid_argument"),
            ("unknown flag", run("regs", "--nope", "1"), 80, "invalid_argument"), ("missing value", run("regs", "--initrd"), 82, "missing_argument"),
            ("bad value", run("regs", "--ram-mib", "1"), 80, "invalid_argument"), ("dns name without dns", run("regs", "--dns-name", "a.test"), 80, "invalid_argument"),
            ("not a kernel", [junk, "--report", rep], 92, "bad_image"), ("kernel missing", [d + "/none", "--report", rep], 92, "bad_image"),
            ("disk is a directory", run("regs", "--disk", d), 93, "bad_disk"), ("no KVM device", run("regs", "--device", d + "/none"), 94, "setup_error"),
            ("report cannot be written", [g("regs"), "--ram-mib", "64", "--expect-file", d + "/expect", "--report", d + "/no/such/r.json"], 86, "report_unwritable"),
            ("timeout", run("hang", "--timeout-ms", "300"), 105, "timeout"), ("output limit", run("flood", "--max-output", "100"), 96, "output_limit"),
            ("guest panic", run("panic"), 97, "guest_panic"), ("guest ends early", run("rebootonly", "--expect-file", d + "/expect"), 98, "guest_error"),
            ("guest shutdown", run("triple"), 99, "guest_shutdown"), ("wild write", run("wild"), 91, "bad_memory"),
            ("memory above the limit", run("regs", "--ram-mib", "3073"), 80, "invalid_argument"),
            ("command line too long", run("regs", "--cmdline", "x" * 2048), 80, "invalid_argument"),
            ("isolate neither on nor off", run("regs", "--isolate", "maybe"), 80, "invalid_argument"),
            ("host egress under isolation", run("regs", "--net", "on", "--tcp-allow", "192.0.2.1:1=127.0.0.1:1"), 80, "invalid_argument"),
            ("host egress under explicit isolation", run("regs", "--isolate", "on", "--net", "on", "--net-public", "on"), 80, "invalid_argument"),
        ]
        for what, args, want, kind in cases:
            if os.path.exists(rep):
                os.remove(rep)
            code, out, err = spore(args)
            if code != want:
                die("%s: exit %d, want %d: %r" % (what, code, want, err[:300]))
            b = error_line(code, out, err, what)
            if b["type"] != kind:
                die("%s: type %s, want %s" % (what, b["type"], kind))
            if what.startswith("host egress") and "--isolate off" not in b.get("message", ""):
                die("%s: refused for another reason: %r" % (what, b.get("message")))
            if what.startswith("isolate neither") and "--isolate" not in b.get("message", ""):
                die("%s: refused for another reason: %r" % (what, b.get("message")))
            if want < 91 and want != 86 and out:
                die("%s: a refused start wrote to stdout: %r" % (what, out[:100]))
            if "--report" in args and want != 86 and args[args.index("--report") + 1] == rep and os.path.exists(rep):
                r = json.load(open(rep))
                if r["ok"] is not False or r["exit_code"] != code or not r["version"]:
                    die("%s: report %r" % (what, r))
        # success: no stderr at all; switches anywhere; a flag's value that looks like a switch stays a value
        for args in (run("regs", "--expect-file", d + "/expect"), ["--yes"] + run("regs", "--expect-file", d + "/expect", "--json", "-y", "--no-interactive"),
                     [g("regs"), "--json", "--cmdline", "--yes", "--report", rep, "--ram-mib", "64", "--expect-file", d + "/expect"]):
            code, out, err = spore(args)
            r = json.load(open(rep)) if code == 0 else {}
            if code != 0 or err or out != b"PASS\n" or r.get("ok") is not True or r.get("exit_code") != 0:
                die("success %r: exit %d stderr %r stdout %r" % (args[-3:], code, err[:200], out[:80]))
            # isolation is the default, and the report says so
            if r.get("isolation") != "on":
                die("success %r without --isolate: report isolation %r, want on" % (args[-3:], r.get("isolation")))
        # the limits themselves are accepted (the controls for the two refusals above)
        for what, more in (("3072 MiB", ["--ram-mib", "3072"]), ("a 2047-byte command line", ["--cmdline", "y" * 2047])):
            code, out, err = spore(run("regs", "--expect-file", d + "/expect", *more))
            if code == 80:
                die("%s must be accepted: %r" % (what, err[:200]))
        # the control for the egress refusal: the same flags with --isolate off pass the parser
        code, out, err = spore(run("regs", "--isolate", "off", "--net", "on", "--tcp-allow", "192.0.2.1:1=127.0.0.1:1", "--device", d + "/none"))
        if code != 94:
            die("host egress with --isolate off must get past the parser: exit %d %r" % (code, err[:200]))
        if json.load(open(rep)).get("isolation") != "off":
            die("--isolate off: report does not say off")
        # every example in the guide is accepted by the parser: with real files and
        # no KVM device it must get as far as "cannot set up the machine"
        # the guide's rule for success, checked both ways
        code, out, err = spore(run("regs"))
        if code != 98 or error_line(code, b"", err, "reboot without --expect-file")["type"] != "guest_error":
            die("a reboot without --expect-file must be guest_error: %d %r" % (code, err[:200]))
        open(d + "/initramfs.gz", "wb").write(b"\0" * 4096)
        open(d + "/disk.img", "wb").write(b"\0" * 1048576)
        open(d + "/data.img", "wb").write(b"\0" * 1048576)
        open(d + "/base.img", "wb").write(b"\0" * 1048576)
        examples = json.loads(about("guide"))["examples"]
        for ex in examples:
            for command in ex["do"]:
                words = shlex.split(command)[1:]
                words = [{"vmlinuz": g("regs"), "expected.txt": d + "/expect", "initramfs.gz": d + "/initramfs.gz", "disk.img": d + "/disk.img", "data.img": d + "/data.img", "base.img": d + "/base.img", "report.json": rep}.get(w, w) for w in words]
                code, out, err = spore(words + ["--device", d + "/none"])
                if code != 94:
                    die("guide example %r: exit %d %r" % (ex["goal"], code, err[:300]))
    print("ok errors: %d failures as one typed line each (exit = code, recoverable only for 100-109), success with empty stderr, switches anywhere, %d guide examples accepted" % (len(cases), len(examples)))

def guide():
    body = json.loads(about("guide"))
    need = {"spore": str, "one_liner": str, "model": dict, "loop": list, "concepts": dict, "commands": dict, "examples": list, "gotchas": list, "version": str, "see_also": list}
    for k, t in need.items():
        if not isinstance(body.get(k), t) or not body[k]:
            die("guide key %s" % k)
    if not all(isinstance(v, list) and all(isinstance(s, str) for s in v) for v in body["commands"].values()):
        die("guide commands are not lists of strings")
    if not all(isinstance(e["goal"], str) and e["do"] and all(isinstance(s, str) for s in e["do"]) for e in body["examples"]):
        die("guide examples")
    version = json.loads(about("version", "--json"))["version"]
    if body["version"] != version or json.loads(about("help-json"))["version"] != version or about("version").split()[1] != version:
        die("the versions differ")
    human = about("guide", "--human")
    for text in [body["one_liner"]] + body["loop"] + body["gotchas"] + list(body["model"].values()) + list(body["concepts"].values()) + [e["goal"] for e in body["examples"]] + sum([e["do"] for e in body["examples"]], []):
        if text not in human:
            die("guide --human lacks: " + text[:80])
    with tempfile.TemporaryDirectory() as d:
        for args in (["guide"], ["guide", "--human"], ["help-json"]):
            code, out, err = spore(args, wrap=["strace", "-f", "-o", d + "/t", "-e", "trace=%network,openat"])
            calls = [l for l in open(d + "/t").read().splitlines() if re.search(r"\b(socket|connect|sendto|bind)\(", l) or re.search(r'"/etc/(hosts|resolv\.conf|nsswitch\.conf|gai\.conf|host\.conf|services)', l)]
            if code or calls or b"\x1b" in out:
                die("%r: exit %d, calls %r" % (args, code, calls[:3]))
    readme = open(root + "/README.md").read()
    page = open(root + "/docs/index.html").read()
    for name, text in (("README.md", readme), ("docs/index.html", page)):
        for word in ("spore guide", "help-json", "--dns", "--net-public", "--tcp-allow"):
            if word not in text:
                die("%s does not mention %s" % (name, word))
    documented = {f for f in re.findall(r"(?<![\w-])--[a-z][a-z0-9-]+", readme)}
    real = parser_flags() | {"--netns", "--allow", "--port25", "--deny", "--race-safe", "--safe"}
    if documented - real:
        die("README names flags that do not exist: %r" % sorted(documented - real))
    print("ok guide: every schema key, --human holds every item, one version, no network call or ANSI; README and page name the main flags and no unknown ones")

if __name__ == "__main__":
    build = os.path.abspath(sys.argv[1])
    for part in sys.argv[2:] or ["static", "errors", "guide"]:
        {"static": static, "errors": errors, "guide": guide}[part]()
