"""The network workload: shell steps, run through dwork.py's step driver."""
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import dwork

GUEST_MAC = "52:54:00:12:34:56"
SUP_MAC = "52:54:00:00:00:01"
exactly = dwork.exactly

def ex(name, command, want):
    return (name, command, exactly(want))

def burst_ok(got):
    m = re.fullmatch(r"burst sent=(\d+) received=(\d+) bad=0", got)
    if not m or int(m.group(1)) != 2000 or not 1 <= int(m.group(2)) <= 2000:
        return "answered %r" % got

UP = [ex("up", "ip link set eth0 up && ip addr add 10.77.0.2/24 dev eth0 && echo ok", "ok")]

def ping(name, count, size):
    return ex(name, "netprobe ping %d %d" % (count, size), "ping size=%d ok=%d bad=0 lost=0" % (size, count))

def steps(kind):
    if kind == "short":
        return UP + [ping("ping", 10, 56), ex("echo", "netprobe echo 20", "echo ok=20 bad=0 lost=0"), ex("closed", "netprobe closed 9", "refused")]
    return UP + [
        ex("mac", "cat /sys/class/net/eth0/address", GUEST_MAC),
        ex("address", "ip -4 -o addr show dev eth0 | awk '{print $4}'", "10.77.0.2/24"),
        ex("busybox-ping", "ping -c 1 -W 2 10.77.0.1 | grep -c '1 packets received'", "1"),
        ex("arp", "awk '$1==\"10.77.0.1\"{print $4}' /proc/net/arp", SUP_MAC),
        ping("ping100", 100, 56)] + [ping("size%d" % s, 3, s) for s in (0, 1, 56, 1000, 1472)] + [
        ex("echo", "netprobe echo 200", "echo ok=200 bad=0 lost=0"),
        ("burst", "netprobe burst 2000", burst_ok),
        ex("closed", "netprobe closed 9", "refused"),
        ex("tcp", "netprobe tcp 10.77.0.1 80", "refused"),
        ex("downup", "ip link set eth0 down && ip link set eth0 up && sleep 1 && netprobe ping 3 56", "ping size=56 ok=3 bad=0 lost=0"),
        ex("log", "dmesg | grep -i -E 'BUG:|Oops|Call Trace|NETDEV WATCHDOG|virtio_net.*(error|bad)' | wc -l", "0")]
