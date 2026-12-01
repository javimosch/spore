#!/usr/bin/env python3
"""spore's decision function against the registry typed here again, apart from
src/policy.src and tools/jail.nft. usage: table.py [builddir]
Source: IANA IPv4 special-purpose registry, entries not marked globally
reachable (192.0.0.0/24 as a whole, and 192.88.99.0/24 which has no mark), plus
multicast."""
import ipaddress, os, random, subprocess, sys, tempfile
here = os.path.dirname(os.path.abspath(__file__))
root = os.path.dirname(os.path.dirname(here))
BLOCKED = [ipaddress.ip_network(n) for n in """0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8
169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16
198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4""".split()]

def blocked(a):
    return any(ipaddress.ip_address(a) in n for n in BLOCKED)

def main():
    build = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "build")
    machin = os.environ.get("MACHIN", "machin")
    with tempfile.TemporaryDirectory() as d:
        subprocess.run([machin, "encode", root + "/src/policy.src", here + "/probe.src"], check=True, stdout=open(d + "/probe.mfl", "w"))
        subprocess.run([machin, "build", d + "/probe.mfl", "-o", d + "/probe"], check=True, capture_output=True)
        edges = set()
        for n in BLOCKED:
            first, last = int(n.network_address), int(n.broadcast_address)
            edges |= {a for a in (first - 1, first, last, last + 1) if 0 <= a < 2**32}
        rng = random.Random(20261201)
        asked = sorted(edges) + [rng.getrandbits(32) for _ in range(10000)]
        # (address, port, expected verdict)
        want = [(str(ipaddress.ip_address(a)), 80, 24 if blocked(a) else 0) for a in asked]
        want += [("93.184.215.14", 25, 27), ("93.184.215.14", 24, 0), ("93.184.215.14", 26, 0), ("93.184.215.14", 65535, 0), ("10.0.0.1", 25, 24)]
        open(d + "/asked", "w").write("".join("%s %d\n" % w[:2] for w in want))
        got = subprocess.run([d + "/probe", d + "/asked"], capture_output=True, text=True, timeout=20, check=True).stdout.split("\n")[:-1]
    expect = ["%s %d" % (w[0], w[2]) for w in want]
    wrong = [(e, g) for e, g in zip(expect, got) if e != g]
    if wrong or len(got) != len(expect):
        sys.exit("FAIL table: %d answers for %d questions, %d wrong, first (expected, got): %r" % (len(got), len(expect), len(wrong), wrong[:6]))
    print("ok table: %d range edges and neighbours, 10000 random addresses, 5 port cases all agree (%d blocked)" % (len(edges), sum(w[2] != 0 for w in want)))

main()
