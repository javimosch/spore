<p align="center"><img src="docs/icon.svg" width="112" alt="spore icon"></p>

# spore (working name)

A small Linux KVM virtual machine supervisor written in MFL
([machin](https://github.com/javimosch/machin)), with a C bridge for the system
calls: a guest with its own kernel, a network reach you list, and a command line
made for scripts and programs. The pair to `cell`: **cell shares the host's kernel; spore
brings its own.**

> **Status: early (`0.1.4`). No security claim yet:** spore is
> not a proven isolation boundary, has had no security review and was not tested
> against a hostile guest. Do not rely on it to contain untrusted code.

[Project page](https://javimosch.github.io/spore/) ·
[cell](https://github.com/javimosch/cell)

## Where it is going

spore aims to become a product:

| | status |
|---|---|
| **Open source** | here now: this repository, [MIT license](LICENSE). No release yet |
| **Enterprise** | planned, not available |
| **Hosted / Cloud** | planned, not available |

No features, prices or dates are promised for the planned offerings. Questions
and ideas: [GitHub issues](https://github.com/javimosch/spore/issues). `spore` is
a working name; trademark, domain and package names are not yet checked.

## What it does today

| | |
|---|---|
| guest | one x86-64 Linux virtual CPU booted from a bzImage, told it runs in a virtual machine (CPUID hypervisor bit), so it uses the KVM clock |
| console | 16550 serial port: spore's stdin and stdout |
| disk | up to four virtio block devices (`--disk` / `--disk-ro`, repeated), each read-write (locked) or read-only; the first at 0xd0000000 irq 5, then 0xd0002000 irq 9, 0xd0003000 irq 10, 0xd0004000 irq 11 |
| network | one virtio network card at 0xd0001000 irq 6; what it reaches is below |

spore tells the guest about no device: give it one
`virtio_mmio.device=4K@ADDRESS:IRQ` entry in `--cmdline` per device, for
example `virtio_mmio.device=4K@0xd0000000:5` for the first disk. The report's
`disk_*` counters sum all disks; `disks` lists each disk's own counters in
command-line order.

### Network reach: nothing unless you say so

With only `--net on`, **the network ends in spore:** it answers ARP, ping and a
UDP echo, resets TCP, and opens no socket.

**Listed targets** (`--tcp-allow GUESTIP:PORT=HOSTIP:PORT`, repeatable, numeric).
spore ends the guest's TCP connection itself, with TCP written in MFL, and
carries it over a host socket to that one target. In the guest, route the
address through `10.77.0.1`. Half-close and resets are passed on both ways, a
cut-off connection is reset rather than closed, and there are at most 64
connections. Whatever you list is reachable.

**Public destinations** (`--net-public on`). The guest may also connect to any
public IPv4 address. Blocked, with a reset and no socket: private, loopback,
link-local (cloud metadata), carrier-grade NAT and the other special ranges in
[src/policy.src](src/policy.src), multicast, every address the host shows in
`/proc/net/fib_trie` when spore starts, your `--tcp-deny CIDR` list, and port 25
(`--net-port25 on` opens it; ports 465 and 587 are not blocked). Only an exact
`--tcp-allow` entry gets past a block.

**Names** (`--dns RESOLVER_IP --dns-name NAME|*.NAME`). The guest's
`resolv.conf` names `10.77.0.1`. Only listed names are looked up; **none listed
means none**. spore is not a pipe: it writes its own query (random ID, the
checked name, type A) to your one resolver, accepts only the matching reply from
its address and port 53, and writes its own answer: A records only, at most 8,
TTL at most 60 s. `AAAA` gets an empty answer, other types are refused.
Addresses the public policy would block are removed from answers (unless listed
with `--tcp-allow`), and connections are judged by address again whatever DNS
said. At most 16 queries wait at once and `--dns-max` (1000) per run. The
resolver may be a private one: naming it lets spore send DNS to it, and does not
let the guest connect to it. **A wildcard lets the guest send data out inside
names;** the resolver and the domain's name server see every lookup.

**A second block outside spore:** [tools/jail.sh](tools/jail.sh) loads
[tools/jail.nft](tools/jail.nft) (the ranges written out again by hand) into a
network namespace you made, then runs spore there without `CAP_NET_ADMIN`:

    tools/jail.sh --netns PID [--allow IP:PORT] [--port25] [--deny CIDR] [--dns IP] -- \
        ./build/spore KERNEL --net on --isolate off --net-public on ...

Only TCP leaves that namespace, plus UDP to the `--dns` address on port 53. Its
exceptions are separate from spore's, and it blocks the addresses of the
namespace it is run from. It does **not** connect the namespace to anything.

**HTTPS** needs nothing special from spore: TLS runs end to end between the guest
program and the server, and spore carries the bytes without seeing inside. The
guest needs a client that **checks certificates**, a list of trusted authorities
and the right time (it has it: KVM clock). **busybox `wget` does not check
certificates.** The tests use Ubuntu's `curl` 8.5.0 and CA list, copied into a
test guest. One limit found there, in `curl` itself and the same with no spore:
an HTTP/1.1 reply with **no stated length** that is cut off without TLS's closing
message is reported as success. Replies with a length or in chunks fail.

**Limits.** spore cannot know a router's public address or a VPN that uses
public ranges: add them with `--tcp-deny` (and `--deny`). Addresses added while
it runs are not seen. No DNS over TCP, no IPv6, no incoming connections, no UDP
forwarding. Data that arrives out of order is dropped, so recovery under
repeated loss is slow. spore runs as whoever starts it (root for the jail), and
**nothing here is tested against a hostile guest or a taken-over spore**.

## Confinement of spore itself

Before the guest starts, spore confines its own process: a scratch root
filesystem with only the files the run was given, scratch `/tmp`, scrubbed
environment, inherited descriptors closed, no new privileges, no
capabilities, and a syscall allowlist without exec/mount/ptrace/socket. This
is `--isolate on`, the default. `--isolate off` runs unconfined and is
required for the host-egress network flags (`--tcp-allow`, `--net-public`,
`--dns`), which are refused otherwise. If the confinement cannot be set up,
spore fails closed with a typed `setup_error` instead of running unconfined.
Every report states `isolation: on` or `off`. This is a tested confinement
mechanism, **not** a security claim: it has not been independently reviewed.

## Use it

    ./build.sh                                   # needs machin 0.150.0 or later
    ./build/spore vmlinuz --initrd initramfs.gz --cmdline 'console=ttyS0 reboot=k panic=-1' \
        --expect-file expected.txt --report report.json

**Success needs `--expect-file`:** every listed console line, in order, and then
a reboot. A reboot alone proves nothing and exits `98`.

### Long runs and stopping

    ./build/spore vmlinuz --initrd initramfs.gz --cmdline 'console=ttyS0 reboot=k panic=-1' \
        --timeout-ms none --max-output none --stop-send 'reboot -f' \
        --expect-file expected.txt --report report.json

A run has a 25 s deadline and an 8 MiB console limit unless you write `none`.
**SIGTERM, SIGINT or SIGHUP stop it** and the report is written. With
`--stop-send TEXT`, spore types TEXT and a newline into the guest's console and
waits `--stop-grace-ms` (default 10000) for the guest to end; a reboot then
counts as usual (exit 0 only if every expected line was seen). Without it, when
the grace passes, or on a second signal, the guest is ended: status `stopped`,
exit 106. SIGKILL writes no report. SIGINT or SIGHUP that the caller had ignored
(as `nohup` does) stays ignored.

spore reads stdin only as fast as the serial port is read, and holds the guest
back while stdout is not read. At the end it waits for an unread stdout until a
stop request or the deadline; `output_undelivered` in the report is then an
upper bound of what was lost. The report also has `ran_ms` and `stop_requested`.

- The serial port has **no line speed**: a large burst on stdin keeps the guest
  busy receiving it (about 20 s per MiB on the test laptop), and its programs
  wait meanwhile. Builds before this change did the same.
- `--stop-send` text goes behind input the guest has not read yet, and text sent
  while the guest is still booting may be lost.
- `--pcap` grows without limit, and `--dns-max` counts for the whole run.
- Send stop signals to the **process**. Linux adds a KVM worker thread to it
  (`kvm-nx-lpage-recovery` on the test host), and a signal aimed at that thread
  by its ID stays pending there: nothing stops.
- No automatic restart, background mode or status while running.

### Scripting spore

spore follows the output and `guide` [CLI specs](https://cli-specs.intrane.fr):

| command | gives |
|---|---|
| `spore guide` | the manual as JSON: model, loop, concepts, every flag, examples, gotchas (`--human` for markdown). Start here |
| `spore help-json` | commands, flags and exit codes as JSON |
| `spore help`, `spore version [--json]` | |

- **Streams:** stdout is the guest's console, byte for byte (it may hold escape
  codes the guest wrote; spore adds none). The result is the JSON file given with
  `--report`. A failure writes **one JSON error line** to stderr; nothing else.
- **Exit status** equals `error.code`: `0` success; `80`–`86` fix the arguments;
  `91`–`99` the guest or a resource failed; `105` deadline and `106` stopped on request (the
  `recoverable` ones); `110`–`115` a spore fault. `spore help-json` lists all.
- Never prompts and never retries. `--json`, `--yes` and `--no-interactive` are
  accepted everywhere.
- spore has no server, so the specs' HTTP routes do not apply. Other specs of
  the family (feedback, update, telemetry, daemon) are not implemented.

## Layout

| path | holds |
|---|---|
| `src/` | the supervisor in MFL: `cli.src` (commands, flags, exit codes, guide), `tcp.src` (TCP), `relay.src` (host sockets), `policy.src` (blocked destinations), `dns.src` (DNS messages), `resolve.src` (DNS sockets) |
| `tools/` | the outer block: `jail.sh`, `jail.nft` |
| `bridge.h`, `bridge/` | the C bridge, one include chain |
| `tests/` | small-guest tests, planted bugs, guest image scripts, and one directory per area |

## Build and test

Needs Linux x86-64, `machin` 0.150.0 or later, a C compiler, `as`, `ld`,
`objcopy`, `nm`, Python 3, and `/dev/kvm` for the tests.

    ./build.sh
    tests/test.py build frames    # 69 cases

**All test groups, what each needs and how to run them:**
[tests/README.md](tests/README.md). Run them in a disposable environment, one
step at a time, each under a 30 s limit.

The tests boot a stock Ubuntu 6.8 kernel, keep ext4 data through a reboot and a
killed supervisor, and run a local Docker container in the guest with no network.
**Power loss was not tested.** Multiple vCPUs and a bare-metal LLM boot were
earlier experiments with other versions and are **not** features of this one.


On 2026-12-01, with the released machin 0.150.0 in a local container on one
laptop, a written list of 260 commands ran on the final build: every group
above, offline blocking and DNS tests, the command-line spec checks and 88
planted bugs and leaks. **257 passed the first time.** The other three: a race
in a test (fixed, and every check using that file run again), a batch that did
not fit the 30 s limit (split), and a Docker memory check that ran past its own
12 s deadline (an older build came close too; it passed when run again). QEMU
references were made in the same container. Some checks have little time margin.

**Real network, small:** from a local container, behind an extra outer rule that
let out only the test destinations, the guest looked up `archive.ubuntu.com`
through `--dns` and fetched a file by name over plain HTTP, 5 of 5 unchanged; a
name that was not listed was refused and not sent.

**HTTPS** (same day, same kind of container; spore's code unchanged since the
260-command run, so that list was not rerun). Offline, through spore: the guest's
`curl` accepted the good server and refused unknown, self-signed, wrong-name,
expired and not-yet-valid certificates as it does with no VM; 16 MiB each way
arrived unchanged; a streamed reply arrived piece by piece; cut-offs ended as
they do with no VM; a marker sent inside TLS did not appear in spore's frame
capture; five planted bugs were caught. Real network, 5 of 5: a verified request
for `openrouter.ai`'s public model list (no key) gave the same model IDs as a
direct request; with only a test authority trusted it was refused. A reserved
wrong name was dropped by that server before any certificate, so wrong-name
rejection was shown offline only.

**Long runs and stopping** (2026-12-04, one laptop, disposable local container):
the 261-command list passed on the first attempt, and 38 of 39 long-run cases
passed (five of them on a rerun, after the one failing case had left its guest
running). One guest ran **11.7 minutes** with a disk write, a TCP request and a
console line each second, then 2000 connections, then a polite stop; spore's
memory outside guest RAM stayed flat in the timed part. A first such run failed
on memory growth per disk write, which was fixed. The failing case: a signal
aimed by thread ID at the kernel's KVM worker thread stops nothing. Longer runs,
output past 64 MiB and input past 1 MiB were not tried.
