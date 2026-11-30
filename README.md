<p align="center"><img src="docs/icon.svg" width="112" alt="spore icon"></p>

# spore (working name)

A small Linux KVM virtual machine supervisor written in MFL
([machin](https://github.com/javimosch/machin)), with a C bridge for the system
calls. The pair to `cell`: **cell shares the host's kernel; spore brings its own.**

**A low-level learning project, not a product. No security claim:** it is not a
proven isolation boundary. The name is a working name; trademark, domain and
package names are not checked. **No license has been chosen yet.**

[Project page](https://javimosch.github.io/spore/) ·
[cell](https://github.com/javimosch/cell)

## What it does today

One vCPU Linux guest with a serial console (16550), a virtio disk and a virtio
network card. **The network ends in the supervisor:** it answers ARP, ping and a
UDP echo, and resets TCP. No DNS, no internet, no socket. Outbound internet
access is being designed.

Earlier experiments, in a separate research workspace that is not published,
used this same program source to boot stock Ubuntu 6.8, keep ext4 data through a
reboot and a killed supervisor, and run a local Docker container in the guest
with no network. **Those full Linux checks have not been rerun from this repo**,
and power loss was not tested. Multiple vCPUs and a bare-metal LLM boot were
earlier experiments with other versions and are **not** features of this one.

## Layout

| path | holds |
|---|---|
| `src/` | the supervisor in MFL |
| `bridge.h`, `bridge/` | the C bridge, one include chain |
| `tests/` | small-guest protocol, device, flood and repeated-boot tests; `netpeer.py` is a separate Python peer by the same author |

## Build and test

Needs Linux x86-64, `machin`, a C compiler, `as`, `ld`, `objcopy`, `nm`, Python
3, and `/dev/kvm` for the tests.

    ./build.sh
    tests/test.py build frames    # 69 cases
    tests/test.py build device    # 40 cases
    tests/test.py build flood
    tests/test.py build cycles

On 2026-11-30 all four passed with machin 0.148.0 in a disposable container. At
setup the generated program source was byte-identical to the experiment it came
from (one usage comment changed afterwards).

## Not in this repo yet

The planted-bug runs, the full Linux checks, the QEMU comparisons and the guest
image scripts.
