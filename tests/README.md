# Tests

The one entry point. There is **no run-everything command**: each line below is
one step, run on its own under a hard 30 s limit (`timeout -s KILL 30 ...`).
Stop at the first failure and read it. Run one step at a time.

**Where:** a disposable Ubuntu 24.04 x86-64 environment (a container works) with
`/dev/kvm`, as root. Never on a machine you care about. Set `MACHIN` if `machin` is not on the
path. `B` is the build directory, `W` a work directory outside the repo.

**What they show:** behaviour of these checks on one host. No speed result and no
security claim. The strict deadlines assume a reasonably idle host: with other
heavy load, boots under `strace` have run past the supervisor's deadline.

## Groups

| group | also needs |
|---|---|
| small guests | C compiler, `as`, `ld`, `objcopy`, `nm`, `strace` |
| Linux serial, disk, network | the above, static libc, `apt-get`, `cpio`, `e2fsprogs`, `unshare`, `ip`, `tcpdump`, `qemu-system-x86_64` |
| Docker | the above, and **already installed**: `docker.io`, `containerd`, `runc`, `kmod`, `apparmor` |
| planted bugs | small guests; the leak's `trace` and `canary` also need the network setup |

### Build and small guests

    ./build.sh B
    tests/test.py B frames          # network card and protocols, 69 cases
    tests/test.py B device          # 40 cases
    tests/test.py B flood           # 1
    tests/test.py B cycles          # 1
    tests/serial/test.py B          # serial port, loader, verdict, 35
    tests/serial/test.py B cycles   # 2
    tests/disk/test.py B            # disk device and disk files, 74
    tests/disk/test.py B cycles     # 1
    machin check B/spore.mfl

### Guest images (nothing is committed or installed)

    tests/fetch.sh W/fetched              # pinned versions, SHA-256 checked
    tests/linux/prepare.sh W W/fetched    # W/serial, W/disk, W/net; hashes in W/manifest.txt

Below, `L=tests/linux`. QEMU's answers are references: make them first.

### Linux, serial console (work directory `W/serial`)

    $L/reference.py W/serial full 1      # then: full 2, short 1, short 2
    $L/lx_test.py W/serial B full
    $L/lx_test.py W/serial B batch 4     # five times: 20 boots
    $L/lx_test.py W/serial B repeat
    $L/lx_test.py W/serial B CASE        # each of the 10 failure cases:

`no-initramfs init-exits init-hangs early-reboot deadline-in-output
output-limit not-bzimage truncated-kernel kernel-does-not-fit
initramfs-does-not-fit`

### Linux, disk (`W/disk`)

    $L/dref.py W/disk gate full                # twice
    $L/dtest.py W/disk B persist full 1        # then: persist full 2
    $L/dtest.py W/disk B cross ours-qemu       # and: cross qemu-ours
    $L/dtest.py W/disk B raw                   # also: readonly, flush-order
    $L/dtest.py W/disk B fault none            # control; then: fault fdatasync, fault pwrite64
    $L/dtest.py W/disk B fault-workload fdatasync   # and: fault-workload pwrite64
    $L/dtest.py W/disk B kill 0 2              # then 2 4, ... 18 20: 20 trials
    $L/dtest.py W/disk B rounds 1              # 20 times: 20 two-boot rounds

Several disks (rules in the script's header; the guest is told about each disk
with its own `virtio_mmio.device=` entry):

    $L/mdisk.sh B W/fetched four on            # then: four off
    $L/mdisk.sh B W/fetched five
    $L/mdisk.sh B W/fetched same on            # then: same off
    $L/mdisk.sh B W/fetched mixed on           # then: mixed off
    $L/mdisk.sh B W/fetched leak on            # then: leak off

### Linux, network (`W/net`)

    $L/nref.py W/net full 1              # then: full 2, short 1, short 2
    $L/ntest.py W/net B full             # includes the capture check
    $L/ntest.py W/net B nonet            # also: trace, canary, disk, repeat
    $L/ntest.py W/net B rounds 3         # until 20 boots (six of 3, one of 2)

Canaries listen only on this machine's loopback and own address.

After each Linux area, `sort W/AREA/tools/ports.txt | uniq -c` lists the ports
with no device that the boots touched. Expect one list.

### Docker (`W/docker`)

The guest disk is built from **copies of this machine's installed** Docker,
tools and libraries; their versions and hashes go to `W/docker/manifest.txt`
(not pinned). This machine's Docker is only read. Record its state before and
after, and compare:

    tests/docker/hoststate.sh > W/docker-before.txt
    tests/docker/mkguest.sh W/docker W/fetched
    D=tests/docker
    $D/dkref.py W/docker boot1 A --fresh      # then: boot2 A; again with B
    $D/dkref.py W/docker controls c --fresh   # protections removed: checks must differ
    $D/dksup.py W/docker B boot1 A --fresh    # then: boot2 A; again with B
    $D/dksup.py W/docker B controls c --fresh
    $D/dksup.py W/docker B cross ours-qemu boot1    # then boot2
    $D/dksup.py W/docker B cross qemu-ours boot1    # then boot2
    $D/dksup.py W/docker B nonet
    $D/dksup.py W/docker B rounds 1           # 10 times
    $D/dksup.py W/docker B fail CASE
    tests/docker/hoststate.sh > W/docker-after.txt && cmp W/docker-before.txt W/docker-after.txt

Failure cases: `no-overlay-module docker-cannot-start too-little-memory
enough-memory disk-full damaged-data deadline-with-container`, then `recover`
(it needs the disk the deadline case left). `enough-memory` is the control for
`too-little-memory`. After a step was cut off, run `tests/docker/idle.sh` first.

### Isolation staging directory (`tests/iso`)

Needs a `/tmp` of its own (a container) and `W/serial`. Each case is one run;
none may leave a `/tmp/spore-iso-*` directory or a spore process behind. The
v0.1.1 binary fails every case (the control).

    tests/iso/staging.sh B W end     # then: fail, term, kill, group

Isolation's properties, read from outside the process that holds the guest
(no_new_privs, seccomp, capabilities, environment, inherited descriptors, the
host's files and root). `off` is the control: every check must see the
unconfined process.

    tests/iso/props.sh B W/fetched on        # then: off

### Planted bugs

Each builds a copy of the repo with one bug; a named case must fail.

    tests/mutants.py net 0 2      # in pairs up to 6 8, then 8 12, 12 16, 16 17
    # on a loaded host, one at a time; if one still passes 30 s (4 did at load 7),
    # build its copy in one step and run tests/test.py COPY frames in the next
    tests/mutants.py disk 0 3     # then 3 6, 6 9, 9 12, 12 15, 15 17
    tests/mutants.py serial 0 3   # then 3 6, 6 9, 9 12, 12 15
    tests/mutants.py mdisk W/fetched 0 1   # one at a time, up to 7 8: several disks
    tests/mutants.py iso W/fetched 0 1     # one at a time, up to 7 8: isolation
    tests/mutants.py cli 0 3               # then 3 6: command line and its limits, no guest
    tests/mutants.py leak W/net frames    # also: trace, canary (spore run with --isolate off), blocked (isolation on: canary silent)

17 network bugs, 17 disk, 8 several-disk (each must fail its `mdisk.sh` case), 8 isolation (each must fail `props.sh on`), 6 command-line (each must fail `tests/cli/spec.py errors`), 15 serial, and a planted leak that connects without
`--tcp-allow`, which three checks must each see. The leaks connect only to
127.0.0.1.

### Public-only blocking (`--net-public`, `tools/jail.sh`)

Needs root, `nft`, `setpriv`, `nsenter`, and the TCP work directory. Offline: all
runs in network namespaces the test makes. `OFF` is a build with the verdict in
`src/policy.src` forced to allow (see `SPORE_OFF` in `mutants.py`), to test the
jail alone and, without it, the control.

    tests/block/table.py B                  # the ranges, typed again, against policy.src
    N="tests/block/net.py W/tcp"
    $N B gate                               # no blocking: listeners and captures work
    $N B public
    $N B blocked both; $N B blocked one     # both layers; spore alone
    $N OFF blocked two; $N OFF blocked none # jail alone; control
    # the same four with `raw` (destinations a Linux guest will not send to)
    # then, with B: again exceptions "port25 1" "port25 2" closed privilege trace round
    tests/mutants.py block W/tcp 0 3        # 13 bugs; run 6 onwards one at a time

### Command line (cli-output-spec, cli-guide-spec)

    cli-spec-conformance check B/spore --specs output,guide   # github.com/javimosch/cli-spec-conformance
    tests/cli/spec.py B static      # every parsed flag and exit code is documented
    tests/cli/spec.py B errors      # needs KVM: 21 failures, success, guide examples
    tests/cli/spec.py B guide       # schema keys, --human, no network, README and page
    tests/linux/hv.py W/net B       # the guest knows it is a VM (flag, KVM clock, year)
    tests/mutants.py hv W/net       # the same without the CPUID bit: must fail
    # only where KVM does not set the bit itself: Linux 6.8 does not (the planted
    # bug is caught); 6.17 (pve2, 2026-12-08) reports it in KVM_GET_SUPPORTED_CPUID,
    # so there the planted bug changes nothing and hv.py rightly still passes

### DNS (`--dns`)

    tests/dns/parser.py table       # src/dns.src itself, --safe; then: damage (40,000 messages)
    N="tests/dns/net.py W/tcp B"    # offline network namespaces, test resolver; needs root and KVM
    $N gate                         # then: resolve linux-nothing small-nothing own-bytes
    $N hostile 1                    # then 2, 3
    # then: inward inward-connect private bounds sequential jailed-udp trace round
    tests/mutants.py dns-stray W/tcp both     # the jail against stray UDP; then: none (control)
    tests/mutants.py dns W/tcp 0 1  # 12 bugs, one at a time

### HTTPS from the guest

Needs `curl`, `openssl` and `ca-certificates` installed (they are copied into a
test guest), root and KVM. After the Linux and TCP preparation:

    tests/https/mkguest.sh W        # W/https: guest with curl, a CA list, a test PKI
    H="tests/https/run.py W B"
    $H gate                         # no VM: the same curl against every server case
    $H ready                        # then: verify bulk many stream cut plaintext round
    tests/https/mutants.py W B insecure # also: testca clock reset byte

### TCP (`--tcp-allow`)

    tests/tcp/prepare.sh W                    # W/tcp, after tests/linux/prepare.sh; T=tests/tcp
    $T/segments.py B                          # hand-made segments against RFC 9293, 22 cases
    $T/run.py gate W/tcp SET                  # each SET directly, no VM, twice: the reference
    $T/run.py W/tcp B SET                     # the same plans through spore: equal results
    #   SET: sizes mib up16 down16 both16 closes resets stalls   (short: used for rounds)
    $T/run.py W/tcp B --lose=g:syn:1,h:synack:1,g:data:1,h:data:1,g:ack:2,h:ack:2,g:fin:1,h:fin:1 both:200000:200000
    $T/run.py W/tcp B --lose=g:every:11,h:every:11 both:40000:40000
    $T/cases.py W/tcp B CASE                  # endings many churn midreset reuse pressure silent
    $T/evidence.py W/tcp B trace              # also: canary, capture
    tests/mutants.py tcp 0 4                  # then 4 7, 7 10
    tests/mutants.py tcp-linux W/tcp 0 1      # then 1 2
    tests/mutants.py leak-unlisted W/tcp trace    # also: canary

`segments.py` uses `--tcp-test-iss`, which fixes the initial sequence number so
replies can be written in advance. `--tcp-lose` drops chosen frames. Both do
nothing unless given. The periodic-loss step uses 40,000 bytes to fit the time
limit; 100,000 did not, because recovery without reassembly is slow.

### Long runs and stopping

Needs root, KVM and the serial, disk and TCP work directories under `W`.

    R="tests/long/run.py W B"
    $R limits                     # then: console writes flushes idle held input
    $R stalled                    # then: resumed drained
    $R stop TERM                  # also: stop INT, stop HUP, stop-more, stop-other
    $R disk                       # then: transfer up, transfer down, pending, lookups
    $R threads 0                  # then 2, 4, 6, 8: SIGTERM at each thread in turn
    $R random 1                   # to random 5: 50 stops at random moments
    tests/mutants.py long W 0     # to 8: nine planted bugs, one at a time
    # on a loaded host 5 (console) may not fit: build its copy in one step,
    # then run `tests/long/run.py W COPY console` in the next; it must FAIL.
    # On a slow CPU (pve2's i5-13400T) console itself, unmodified, passes 30 s:
    # there 5 cannot be judged; run it where the unmodified console passes

    $R soak                       # NOT under 30 s: one guest for 11 minutes,
                                  # then 2,000 connections (about 12 minutes)

Memory is measured as resident pages of spore outside guest RAM
(`/proc/PID/smaps`): after warm-up at most 8 MiB more, and 1 MiB in the second
half.

## Limits

SIGKILL tests a supervisor crash, **not power loss**. The Python network peer and
the capture checker are separate code by the same author as the protocols; the
guest's Linux stack and `tcpdump` are the outside checks. The Docker checks say
nothing about safety with untrusted containers. One vCPU.
