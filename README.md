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
network card. **The network ends in the supervisor:** it answers ARP, ping and a
UDP echo, and resets TCP. No DNS, no internet, no socket. Outbound internet
access is being designed.

The tests in this repo boot a stock Ubuntu 6.8 kernel, keep ext4 data through a
reboot and a killed supervisor, and run a local Docker container in the guest with
no network. **Power loss was not tested.** Multiple vCPUs and a bare-metal LLM
boot were earlier experiments with other versions and are **not** features of
this one.

## Layout

| path | holds |
|---|---|
| `src/` | the supervisor in MFL |
| `bridge.h`, `bridge/` | the C bridge, one include chain |
| `tests/` | small-guest tests, planted bugs, guest image scripts; `netpeer.py` is a separate Python peer by the same author |
| `tests/linux/`, `tests/docker/` | Linux serial, disk, network and Docker checks, with QEMU references |

## Build and test

Needs Linux x86-64, `machin`, a C compiler, `as`, `ld`, `objcopy`, `nm`, Python
3, and `/dev/kvm` for the tests.

    ./build.sh
    tests/test.py build frames    # 69 cases

**All test groups, what each needs and how to run them:**
[tests/README.md](tests/README.md). Run them in a disposable environment, one
step at a time, each under a 30 s limit.

On 2026-11-30 every step listed there passed with machin 0.148.0 in a disposable
container on one host. Not on the first try for all of them: while another heavy
job loaded the host, `flush-order`, the forced-`fdatasync` workload and the
network `trace` ran past the supervisor's deadline during boot, and some batches
ran past 30 s. The three checks passed unchanged on one rerun when the load was
lower; the batches were made smaller.
