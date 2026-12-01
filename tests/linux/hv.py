#!/usr/bin/env python3
"""The guest knows it is a virtual machine. usage: hv.py WORK BUILD
WORK: a network work directory. Without CPUID's hypervisor bit, some hosts'
guests find no KVM clock (the year is 1970) and probe hardware spore lacks."""
import os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import nwork, ntest, dwork

def main():
    work, build = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
    year = str(time.gmtime().tm_year)
    steps = [nwork.ex("flag", "busybox grep -m1 -c ' hypervisor' /proc/cpuinfo", "1"),
             nwork.ex("kvm", "busybox dmesg | busybox grep -c 'Hypervisor detected: KVM'", "1"),
             nwork.ex("year", "busybox date -u +%Y", year),
             nwork.ex("msr", "busybox dmesg | busybox grep -c 'unchecked MSR access'", "0")]
    try:
        ntest.sup_run(work, build, nwork.UP + steps, tag="hv")
    except dwork.Failed as e:
        sys.exit("FAIL hv: %s" % str(e)[:600])
    print("ok hv: the guest has the hypervisor flag, detects KVM, knows the year %s and probes no missing register" % year)

main()
