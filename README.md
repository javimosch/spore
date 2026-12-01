<p align="center"><img src="docs/icon.svg" width="112" alt="spore icon"></p>

# spore (working name)

A small Linux KVM virtual machine supervisor written in MFL
([machin](https://github.com/javimosch/machin)), with a C bridge for the system
calls. The pair to `cell`: **cell shares the host's kernel; spore brings its own.**

**A low-level learning project, not a product. No security claim:** it is not a
proven isolation boundary. The name is a working name; trademark, domain and
package names are not checked. [MIT license](LICENSE).

[Project page](https://javimosch.github.io/spore/) ·
[cell](https://github.com/javimosch/cell)

## What it does today

One vCPU Linux guest with a serial console (16550), a virtio disk and a virtio
network card. By default **the network ends in the supervisor:** it answers ARP,
ping and a UDP echo, resets TCP, and opens no socket.

**TCP to listed destinations.** With `--tcp-allow GUESTIP:PORT=HOSTIP:PORT`
(repeatable, numeric only) spore ends the guest's TCP connection itself, written
in MFL, and carries it over a host socket to that one target:

    --net on --tcp-allow 192.0.2.1:9000=127.0.0.1:8000

In the guest, route that address through `10.77.0.1`. Half-close and resets are
passed on in both directions, a cut-off connection is reset rather than closed,
and there are at most 64 connections.

Whatever you list this way is reachable.

**Public destinations only.** With `--net-public on` the guest may also connect
to any public IPv4 address, by number. Blocked, with a reset to the guest and no
socket: private, loopback, link-local (cloud metadata), carrier-grade NAT and the
other special ranges in [src/policy.src](src/policy.src), multicast, every address
the host shows in `/proc/net/fib_trie` when spore starts, your `--tcp-deny CIDR`
list, and port 25 (`--net-port25 on` opens it; ports 465 and 587 are not
blocked). Only an exact `--tcp-allow` entry gets past a block.

**A second block outside spore:** `tools/jail.sh` loads
[tools/jail.nft](tools/jail.nft) (the ranges written out again by hand) into a
network namespace you made, then runs spore there without `CAP_NET_ADMIN`:

    tools/jail.sh --netns PID [--allow IP:PORT] [--port25] [--deny CIDR] -- \
        ./build/spore KERNEL --net on --net-public on ...

It has its own exception and port 25 settings, and blocks the addresses of the
namespace it is run from. It does **not** connect the namespace to anything.

**Little shown on the real internet.** The blocking controls (each layer alone,
and none) run only on an offline network made of namespaces. One later test, from
a local container on one network, with an extra outer rule that let out only the
test destinations: the guest fetched a file by plain HTTP from a numeric public
address five times unchanged and got a reply from a second one; the blocked
destinations it tried got no packet. No HTTPS was tried. There is no DNS, so no
names. spore cannot know a
router's public address or a VPN that uses public ranges: add them with
`--tcp-deny` (and `--deny`). Addresses added while it runs are not seen. spore
runs as root, and the jail is **not a sandbox**: nothing here is tested against a
spore process that has been taken over.

Known limits: data that arrives out of order is dropped, so recovery under
repeated loss in both directions is slow (waits double, up to seconds; the virtual
link lost nothing in these tests unless told to). No window scaling, SACK,
timestamps, IPv6, incoming connections or UDP forwarding. No speed result.

The tests in this repo boot a stock Ubuntu 6.8 kernel, keep ext4 data through a
reboot and a killed supervisor, and run a local Docker container in the guest with
no network. **Power loss was not tested.** Multiple vCPUs and a bare-metal LLM
boot were earlier experiments with other versions and are **not** features of
this one.

## Layout

| path | holds |
|---|---|
| `src/` | the supervisor in MFL; `tcp.src` is the TCP state machine, `relay.src` the host sockets, `policy.src` the blocked destinations |
| `tools/` | the outer block: `jail.sh`, `jail.nft` |
| `bridge.h`, `bridge/` | the C bridge, one include chain |
| `tests/` | small-guest tests, planted bugs, guest image scripts; `netpeer.py` is a separate Python peer by the same author |
| `tests/linux/`, `tests/docker/` | Linux serial, disk, network and Docker checks, with QEMU references |

## Build and test

Needs Linux x86-64, `machin` 0.150.0 or later, a C compiler, `as`, `ld`, `objcopy`, `nm`, Python
3, and `/dev/kvm` for the tests.

    ./build.sh
    tests/test.py build frames    # 69 cases

**All test groups, what each needs and how to run them:**
[tests/README.md](tests/README.md). Run them in a disposable environment, one
step at a time, each under a 30 s limit.

On 2026-11-30, with the released machin 0.150.0 in a disposable container on one
host, the small-guest, Linux serial, disk, network and Docker steps, the planted
bugs and the TCP steps passed. The QEMU reference answers were the ones made
earlier that day from unchanged images; they were not made again. Two older
checks failed first and were fixed before passing: a capture file was not emptied
before reuse (a spore bug), and a new trace case had too short a deadline. Some
batches ran past 30 s and were made smaller. Earlier the same day, with machin
0.148.0 and a loaded host, `flush-order`, the forced-`fdatasync` workload and the
network `trace` each ran past the supervisor's deadline once and passed on one
rerun: these three have little time margin. **Correction:** when this was first
written, the `device`, `flood` and `cycles` groups had not run on the TCP build;
they were run on it on 2026-12-01 and passed.

On 2026-12-01, with public-only blocking added, a written list of 212 commands
passed on the final build, including 75 planted bugs and leaks and the offline
blocking tests. Two commands failed first: a missing Docker base image (removed
by an earlier cleanup, then rebuilt) and the Docker no-network check, which ran
past the supervisor's deadline on a busy host. The previous build did the same in
one of two tries, so this check has little time margin too. The QEMU reference
answers were again the earlier ones.
