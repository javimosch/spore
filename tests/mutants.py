#!/usr/bin/env python3
"""Plant one bug at a time in a copy of the repo; the tests must fail at the
named case.
usage: mutants.py net|disk|serial|tcp FIRST LAST (half open)
       mutants.py tcp-linux WORK FIRST LAST
       mutants.py hv WORK                  (WORK: network work directory)
       mutants.py dns WORK FIRST LAST
       mutants.py dns-stray WORK both|none  (a spore that also sends UDP elsewhere)
       mutants.py block WORK FIRST LAST      (WORK: tcp work directory; needs root)
       mutants.py mdisk FETCHED FIRST LAST   (several disks; FETCHED from tests/fetch.sh)
       mutants.py cli FIRST LAST             (command line and its limits, checked by tests/cli/spec.py errors)
       mutants.py iso FETCHED FIRST LAST     (isolation, seen from outside by tests/iso/props.sh)
       mutants.py leak WORK frames|trace|canary|blocked
           the leak that connects WITHOUT --tcp-allow (WORK: network work directory)
       mutants.py leak-unlisted WORK trace|canary
           the leak that connects to something NOT listed (WORK: tcp work directory)"""
import concurrent.futures, os, shutil, subprocess, sys, tempfile
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# THE LEAK: copies the payload of UDP datagrams (other than echo) to a TCP
# connection on LOOPBACK port 47999, where only our canary ever listens. The
# address is a constant: whatever the guest asks for, nothing leaves this host.
LEAK = ('netdev.src', "            d = capture_frame(d, d.frame_in, n)\n",
        '''            d = capture_frame(d, d.frame_in, n)
            if n > 42 && peek_u8(d.frame_in, 23) == 17 && be16(d.frame_in, 36) != 7 {
                leak_fd := dial("127.0.0.1", 47999)
                if leak_fd >= 0 {
                    _ := write_bytes(leak_fd, ptr_bytes(d.frame_in + 42, n - 42))
                    close(leak_fd)
                }
            }
''')
NET = [  # name, file, original, planted, group, case that must fail
 ("wrong IPv4 checksum sent", "netstack.src", "put16(out, 24, finish_sum(add_words(0, out, 14, 20)))", "put16(out, 24, finish_sum(add_words(1, out, 14, 20)))", "frames", "ping-0"),
 ("wrong ICMP checksum sent", "netstack.src", "put16(out, 36, finish_sum(add_words(0, out, 34, n)))", "put16(out, 36, finish_sum(add_words(1, out, 34, n)))", "frames", "ping-0"),
 ("wrong UDP checksum sent", "netstack.src", "put16(out, 40, c)\n", "put16(out, 40, c ^ 1)\n", "frames", "udp-echo-0"),
 ("received IP checksum not verified", "netstack.src", "if finish_sum(add_words(0, f, 14, 20)) != 0 {", "if false {", "frames", "ip-bad-checksum"),
 ("received UDP checksum not verified", "netstack.src", "if be16(f, 40) != 0 && finish_sum", "if false && finish_sum", "frames", "udp-bad-checksum"),
 ("length check removed", "netstack.src", "if total < 20 || total > n - 14 {", "if false {", "frames", "ip-total-past-frame"),
 ("frame for another address answered", "netstack.src", "if be32(f, 30) != sup_ip() {", "if false {", "frames", "other-destination"),
 ("ARP answered for another address", "netstack.src", "if be32(f, 38) != sup_ip() {", "if false {", "frames", "arp-for-another-address"),
 ("fragment accepted", "netstack.src", "if (be16(f, 20) & 0x3fff) != 0 {", "if false {", "frames", "ip-more-fragments"),
 ("wrong reply payload", "netstack.src", "copy_bytes(out, 42, f, 42, n - 8)", "copy_bytes(out, 42, f, 42, n - 9)", "frames", "udp-echo-1"),
 ("drop not counted", "netdev.src", "} else { dropped(d, dropped_for) }", "}", "frames", "runt"),
 ("reply queue unbounded", "netdev.src", "if d.tail - d.head >= slots() {", "if false {", "device", "reply-queue-is-bounded-and-ordered"),
 ("receive buffer size check removed", "netdev.src", "if total < hdr_size() + n {", "if false {", "device", "rx-buffer-too-small"),
 ("guest address check removed", "netdev.src", "if net_in_ram(d, addr, length) == false {", "if false {", "device", "tx-buffer-outside-ram"),
 ("transmit used-ring wrong", "netdev.src", "d.tx = complete(d, d.tx, first, 0)", "d.tx = complete(d, d.tx, first + 1, 0)", "device", "split-buffers"),
 ("receive interrupt not raised", "netdev.src", "        d.to_guest = d.to_guest + 1\n        d.int_status = d.int_status | 1\n", "        d.to_guest = d.to_guest + 1\n", "device", "receive-interrupt"),
 ("memory kept per guest frame", "netdev.src", "            d = capture_frame(d, d.frame_in, n)\n", "            d = capture_frame(d, d.frame_in, n)\n            poke_u8(alloc(4096), 0, 1)\n", "flood", "flood"),
]
EARLY = ("                    r.disk = reg_write(r.disk, mmio_off, mmio_size & 15, payload)\n",
         "                    if mmio_off == 0x50 {\n                        r.disk.int_status = 1\n                        r = disk_line(v, r)\n                    }\n"
         "                    r.disk = reg_write(r.disk, mmio_off, mmio_size & 15, payload)\n")
DISK = [  # name, file, original, planted, case that must fail, test group
 ("flush without fdatasync", "blk.src", "if kd_fdatasync(d.fd) == 0 {", "if true {", "flush-reaches-fdatasync", "cases"),
 ("fdatasync error ignored", "blk.src", "if kd_fdatasync(d.fd) == 0 {", "if kd_fdatasync(d.fd) <= 0 {", "flush-error-reaches-guest", "cases"),
 ("write error ignored", "blk.src", "ok = kd_pwrite(d.fd, d.mem + addrs[i] + start, take, off + moved) == 0 }", "ok = kd_pwrite(d.fd, d.mem + addrs[i] + start, take, off + moved) <= 0 }", "write-error-reaches-guest", "cases"),
 ("FLUSH not offered", "blk.src", 'bits = 1 << kv_const("F_FLUSH")\n', "bits = 0\n", "identity", "cases"),
 ("success without writing", "blk.src", "if to_disk { ok = kd_pwrite(d.fd, d.mem + addrs[i] + start, take, off + moved) == 0 }", "if to_disk { ok = true }", "write-sector", "cases"),
 ("interrupt before the data", "vmm.src", EARLY[0], EARLY[1], "data-written-before-interrupt", "cases"),
 ("buffer bound check removed", "blk.src", "if in_ram(d, addr, length) == false { why", "if false { why", "buffer-starts-at-end-of-ram", "cases"),
 ("descriptor loop limit removed", "blk.src", "if seen > d.num {", "if false {", "descriptor-loop", "cases"),
 ("sector range check removed", "blk.src", "yes = bytes_wanted % 512 == 0 && sector >= 0 && count <= sectors && sector <= sectors - count", "yes = bytes_wanted % 512 == 0", "write-past-end", "cases"),
 ("sector offset wrong", "blk.src", "sector * 512, true) {", "sector * 512 + 512, true) {", "write-sector", "cases"),
 ("read-only not enforced by device", "blk.src", "if d.ro == 1 || c.wtotal != 1 ||", "if c.wtotal != 1 ||", "read-only-write-refused", "cases"),
 ("read-only disk opened read-write", "bridge/disk.h", "(readonly ? O_RDONLY : O_RDWR)", "O_RDWR", "read-only-opened-read-only", "cases"),
 ("non-regular file accepted", "vmm.src", "if kd_is_regular(r) == 0 {", "if false {", "directory-refused-read-only", "cases"),
 ("lock skipped", "vmm.src", "l := kd_lock(r, exclusive)", "l := 0", "held-image-refused", "cases"),
 ("disk interrupt not raised", "vmm.src", 'poke_u32(q, kx_const("irq.level"), want)\n        rc := kh_ioctl(v.disk_irq_fd', 'poke_u32(q, kx_const("irq.level"), 0)\n        rc := kh_ioctl(v.disk_irq_fd', "data-written-before-interrupt", "cases"),
 ("used-ring index wrong", "blk.src", "poke_u16(d.mem + d.used, 2, d.used_idx)", "poke_u16(d.mem + d.used, 2, d.used_idx + 1)", "read-sector", "cases"),
 ("disk descriptor leaked", "vmm.src", "    if v.disk_fd >= 0 { _ = kh_close(v.disk_fd) }\n", "", "cycles", "cycles"),
]
SERIAL = [  # name, file, original, planted, case that must fail
 ("DLAB ignored", "uart.src", "    sent = -1\n    dlab := (u.lcr & 0x80) != 0\n", "    sent = -1\n    dlab := false\n", "registers"),
 ("loopback test wrong", "uart.src", "if (u.mcr & 0x08) != 0 { value = value | 0x80 }", "", "registers"),
 ("interrupt never raised", "vmm.src", 'poke_u32(q, kx_const("irq.level"), level)', 'poke_u32(q, kx_const("irq.level"), 0)', "transmit-interrupts"),
 ("interrupt never lowered", "vmm.src", "    if pulse && r.uart.level == 1 { r = set_irq(v, r, 0) }\n    if want != r.uart.level {", "    if want == 1 && r.uart.level == 0 {", "transmit-interrupts"),
 ("wrong interrupt identify", "uart.src", "value = 0x04 }", "value = 0x06 }", "interrupt-identify"),
 ("input overwrites unread input", "uart.src", "    u.tail = u.tail + 1\n}", "    u.tail = u.tail + 1\n    u.head = u.tail - 1\n}", "receive-interrupts"),
 ("batch kept across loopback", "vmm.src", "port != 0x3f8 {\n                            have = 0", "port != 0x3f8 && port != 0x3fc {\n                            have = 0", "batch-loopback"),
 ("batch kept with DLAB set", "vmm.src", "port != 0x3f8 {\n                            have = 0", "port != 0x3f8 && port != 0x3fb {\n                            have = 0", "batch-divisor"),
 ("FIFO clear loses batched input", "vmm.src", "                        told = report_used(events, used, told)\n", "                        if dir == kh_const(\"IO_OUT\") && port == 0x3fa { used = have }\n                        told = report_used(events, used, told)\n", "batch-fifo-clear"),
 ("success on reboot alone", "vmm.src", "} else if r.matched < len(cfg.expect) {", "} else if false {", "reboot-alone"),
 ("stale marker accepted", "vmm.src", "text == cfg.expect[r.matched] {", "len(text) > 0 && contains(cfg.expect[r.matched], text) {", "stale-marker"),
 ("panic not detected", "vmm.src", 'contains(line, "Kernel panic - not syncing") || ', "", "panic-then-reboot"),
 ("unknown ports not recorded", "vmm.src", "    key := port * 2\n", "    if port >= 0 { return }\n    key := port * 2\n", "unknown-ports"),
 ("kernel size check removed", "bzimage.src", "if k.need_end <= 0 || k.need_end > ram {", "if false {", "kernel-too-big"),
 ("wrong data selector", "vmm.src", 'flat_segment(sregs, "sregs.ds", 0x18, 3)', 'flat_segment(sregs, "sregs.ds", 0x10, 3)', "entry-state"),
]

TCP = [  # name, file, original, planted, segment case that must fail
 ("wrong acknowledgment number", "tcp.src", "n = tcp_header(c, out, seq, tg(c, tf_rcv_nxt()), flags, wnd, false)", "n = tcp_header(c, out, seq, tg(c, tf_rcv_nxt()) + 1, flags, wnd, false)", "data-is-acknowledged"),
 ("wrong TCP checksum sent", "netdev.src", "put16(d.frame_out, 50, finish_sum(add_words(pseudo(rip, guest_ip(), 6, n), d.frame_out, 34, n)))", "put16(d.frame_out, 50, finish_sum(add_words(pseudo(rip, guest_ip(), 6, n), d.frame_out, 34, n)) ^ 1)", "handshake"),
 ("guest reset closes the host side cleanly", "relay.src", "        if clean == false {\n", "        if false {\n", "exact-reset-reaches-the-host-as-a-reset"),
 ("host error read as end of stream", "relay.src", "        if payload == 1 {\n", "        if payload >= 1 {\n", "host-reset-reaches-the-guest-as-a-reset"),
 ("no retransmission", "tcp.src", "    ts(c, tf_snd_nxt(), tg(c, tf_snd_una()))\n    if st == ts_syn_rcvd()", "    if st == ts_syn_rcvd()", "lost-acknowledgment-is-retransmitted"),
 ("guest window ignored", "tcp.src", "usable := tg(c, tf_snd_wnd()) - seq_diff(snd, tg(c, tf_snd_una()))", "usable := 65535", "closed-window-is-probed-and-reopens"),
 ("unlisted port allowed", "netstack.src", "peek_u64(allow, 8 + i * 24) == ip && peek_u64(allow, 16 + i * 24) == port", "peek_u64(allow, 8 + i * 24) == ip", "unlisted-port-is-reset"),
 ("sequence check removed", "tcp.src", "        if fits == false && again == false {\n", "        if false {\n", "unacceptable-segment-cannot-acknowledge"),
 ("data for unsent acknowledgment kept", "tcp.src", "    if tcp_process_ack(c, ack, wnd, now) == false { return }\n", "    _ := tcp_process_ack(c, ack, wnd, now)\n", "ack-of-unsent-data-drops-the-segment"),
 ("any reset number accepted", "tcp.src", "        if at == 0 {\n", "        if at >= 0 {\n", "reset-inside-the-window-is-challenged"),
]
TCP_LINUX = [  # name, file, original, planted, command, words the failure must hold
 ("half-close shuts both directions", "relay.src", '_ := sock_shutdown(fd, "write")', '_ := sock_shutdown(fd, "both")', ["tests/tcp/run.py", "guest-half:0:300000"], "guest-half"),
 ("connection never freed", "relay.src", "        ks(sk, slot, kf_started(), 0)\n        tcp_release(c)\n", "", ["tests/tcp/cases.py", "reuse"], "FAIL reuse:"),
]
# connects, on loopback, to whatever port the guest asked for although it is not
# listed: nothing can leave the host
UNLISTED = ("netdev.src", "        which := allow_target(d.allow, rip, rport)\n", """        which := allow_target(d.allow, rip, rport)
        if which < 0 {
            stray := dial("127.0.0.1", rport)
            if stray >= 0 {
                _ := write(stray, "unlisted")
                close(stray)
            }
        }
""")

# --net-public and the jail. name, [(file, original, planted)...], what runs
# ("table", or a case and layers of tests/block/net.py), words its failure holds
SPORE_OFF = ("policy.src", "    why = 0\n    if pol_special(ip)", "    why = 0\n    if table != 0 { return }\n    if pol_special(ip)")
def policy(old, new):
    return [("policy.src", old, new)]
BLOCK = [
    ("one range missing", policy("        pol_in(ip, ip4(169, 254, 0, 0), 16) ||\n", ""), "table", ["FAIL table:", "169.254."]),
    ("mask one bit too wide", policy("ip4(100, 64, 0, 0), 10)", "ip4(100, 64, 0, 0), 9)"), "table", ["FAIL table:", "100."]),
    ("mask one bit too narrow", policy("ip4(172, 16, 0, 0), 12)", "ip4(172, 16, 0, 0), 13)"), "table", ["FAIL table:", "172."]),
    ("first address of a range missed", policy("pol_in(ip, ip4(10, 0, 0, 0), 8)", "(ip > ip4(10, 0, 0, 0) && ip <= ip4(10, 255, 255, 255))"), "table", ["FAIL table:", "10.0.0.0 24"]),
    ("last address of a range missed", policy("pol_in(ip, ip4(198, 18, 0, 0), 15)", "(ip >= ip4(198, 18, 0, 0) && ip < ip4(198, 19, 255, 255))"), "table", ["FAIL table:", "198.19.255.255"]),
    ("port 25 allowed", policy("    if port == 25 && peek_u64(table, pol_at() + 8) != 1 { why = d_blocked_port25() }\n", ""), "table", ["FAIL table:", "93.184.215.14 27"]),
    ("local addresses not read", policy("    for _, ip := range local {", "    for _, ip := range []int{} {"), "blocked one", ["HEARD", "11.11.11.11"]),
    ("deny list ignored", policy("    for _, entry := range denied {", "    for _, entry := range []string{} {"), "blocked one", ["HEARD", "13.13.13.13"]),
    ("exception ignores the port", [("netstack.src", " && peek_u64(allow, 16 + i * 24) == port", "")], "exceptions", ["FAIL exceptions, both"]),
    ("checks one address, connects another", [("relay.src", "host = ip4_text(tcp_remote(c))", "host = ip4_text(tcp_remote(c) ^ 1)")], "public", ["FAIL"]),
    ("only the first SYN is blocked", [("netdev.src", "            if blocked == 0 { which = -2 }\n", """            last := pol_size() - 8
            if blocked != 0 {
                if peek_u64(d.allow, last) == rip + 1 { blocked = 0 }
                poke_u64(d.allow, last, rip + 1)
            }
            if blocked == 0 { which = -2 }
""")], "again", ["FAIL"]),
    ("one jail rule missing", [SPORE_OFF, ("tools/jail.nft", "        ip daddr 192.168.0.0/16 counter reject\n", "")], "blocked two", ["HEARD", "192.168.50.1"]),
    ("spore keeps CAP_NET_ADMIN", [("tools/jail.sh", "setpriv --bounding-set=-net_admin --inh-caps=-net_admin -- ", "")], "privilege", ["CAP_NET_ADMIN is there"]),
]

# --dns. name, [(file, original, planted)...], what runs ("parser PART" or a case
# of tests/dns/net.py), words its failure holds
SENDS = "        if udp_sendto(fd, resolver, 53, query) == len(query) {\n"
STRAY = ("resolve.src", SENDS, '        _ := udp_sendto(fd, "93.184.215.14", 5353, query)\n' + SENDS)
CALL = "go dns_ask(i, x.address, name, kn_random32() & 0xffff, x.outs[i], events)"
DNS = [
    ("id not checked", [("dns.src", "if len(m) < 12 || d16(m, 0) != id { return }", "if len(m) < 12 { return }")], "parser table", ["FAIL table", "wrong id"]),
    ("source not checked", [("resolve.src", "else if from != resolver || port != 53 {", "else if false {")], "hostile 1", ["FAIL hostile 1", "h-src"]),
    ("question not checked", [("dns.src", "if ok == false || asked != name || after + 4 > len(m) || d16(m, after) != 1 || d16(m, after + 2) != 1 { return }", "if ok == false || after + 4 > len(m) { return }")], "parser table", ["FAIL table", "another question"]),
    ("unlisted name forwarded", [("netdev.src", "else if act == dq_refuse() || dns_listed(d.names, name) == false {", "else if act == dq_refuse() {")], "linux-nothing", ["FAIL linux-nothing", "secret.evil.test"]),
    ("wildcard matches a bare suffix", [("dns.src", "tail := substr(p, 1, len(p))", "tail := substr(p, 2, len(p))")], "parser table", ["FAIL table", "badexample.com"]),
    ("guest bytes forwarded", [("resolve.src", "func dns_ask(slot, resolver, name, id, out, events) {", "func dns_ask(slot, resolver, name, id, raw, out, events) {"),
        ("resolve.src", "query := dns_upstream(id, name)", "query := raw"),
        ("resolve.src", "                " + CALL, """                id := kn_random32() & 0xffff
                length := peek_u64(p, 16)
                was := (peek_u8(p, 32) << 8) | peek_u8(p, 33)
                dp16(p, 32, id)
                raw := ptr_bytes(p + 32, length)
                dp16(p, 32, was)
                go dns_ask(i, x.address, name, id, raw, x.outs[i], events)""")], "own-bytes", ["FAIL own-bytes"]),
    ("inward address not removed", [("netdev.src", "if pol_verdict(d.allow, ip, 443) != 0 && allow_ip", "if false && allow_ip")], "inward", ["FAIL inward"]),
    ("ttl not capped", [("dns.src", "least := dns_max_ttl()", "least := 0x7fffffff")], "parser table", ["FAIL table", "ttl capped"]),
    ("compression loop not limited", [("dns.src", "            if target >= barrier { return }\n", "")], "parser table", ["FAIL parser", "hang"]),
    ("waiting limit removed", [("netdev.src", "            } else if room < 0 {", "            } else if room < -1 {"),
        ("netdev.src", "                p := dns_slot(dm, room)\n", "                if room < 0 { room = 0 }\n                p := dns_slot(dm, room)\n")], "bounds", ["FAIL"]),
    ("socket not closed", [("resolve.src", "        close(fd)\n", "")], "sequential", ["FAIL sequential"]),
    ("jail's udp rule missing", [("tools/jail.nft", '        meta l4proto != tcp counter reject comment "not-tcp"\n', "")], "jailed-udp", ["FAIL jailed-udp"]),
]

MDISK = [  # name, planted changes, mdisk.sh case, words the failure must hold
    ("extra disks on the first disk's line", [("blk.src", "func xdisk_irq(i) (n) { n = 9 + i }", "func xdisk_irq(i) (n) { n = 5 }")], "four on", "FAIL"),
    ("extra disk window moved", [("blk.src", "func xdisk_base(i) (n) { n = 0xd0002000 + i * 0x1000 }", "func xdisk_base(i) (n) { n = 0xd0003000 + i * 0x1000 }")], "four on", "FAIL"),
    ("extra disk read-only flag lost", [("vmm.src", "new_disk(xf, v.xd_sizes[xi], cfg.xdisks_ro[xi], v.mem, v.mem_size)", "new_disk(xf, v.xd_sizes[xi], 0, v.mem, v.mem_size)")], "four on", "FAIL"),
    ("extra disks report the first disk's counters", [("vmm.src", "t = append(t, count_of(xi + 1, cfg.xdisks_ro[xi], d))", "t = append(t, count_of(xi + 1, cfg.xdisks_ro[xi], r.disk))")], "four on", "FAIL per-disk"),
    ("extra disks not bound in the jail", [("iso.src", "        r = ki_bind(xp, 1 - cfg.xdisks_ro[xi])\n", "")], "four on", "FAIL"),
    ("fifth disk accepted", [("blk.src", "func xdisk_max() (n) { n = 3 }", "func xdisk_max() (n) { n = 4 }")], "five", "FAIL rule 3"),
    ("same path read-write and read-only let through", [("main.src", "if cfg.disk != \"\" && val == cfg.disk && (ro == 0 || cfg.disk_ro == 0)", "if false && val == cfg.disk && (ro == 0 || cfg.disk_ro == 0)")], "mixed on", "FAIL same file"),
    ("refused disk leaves earlier disks open", [("vmm.src", "            for _, f := range xfds { _ = kh_close(f) }\n", "")], "leak on", "FAIL refused disk"),
]

ISO = [  # name, planted changes, props.sh case, words the failure must hold
    ("environment not scrubbed", [("bridge/iso.h", "    ki_scrub_env();\n\n#ifdef", "\n#ifdef")], "on", "FAIL confinement"),
    ("inherited descriptors kept", [("bridge/iso.h", '    if (syscall(SYS_close_range, 3, ~0u, 0) != 0 && errno != ENOSYS)\n        return ki_fail("close_range");\n', "")], "on", "FAIL confinement"),
    ("root not switched", [("bridge/iso.h", '    if (syscall(SYS_pivot_root, ".", ".oldroot") != 0) return ki_fail("pivot_root");\n    if (umount2("/.oldroot", MNT_DETACH) != 0) return ki_fail("umount old root");\n', "")], "on", "FAIL confinement"),
    ("old root left mounted", [("bridge/iso.h", '    if (umount2("/.oldroot", MNT_DETACH) != 0) return ki_fail("umount old root");\n    rmdir("/.oldroot");\n', "")], "on", "FAIL confinement"),
    ("capabilities kept", [("bridge/iso.h", '    if (syscall(SYS_capset, &hdr, capd) != 0) return ki_fail("capset");\n', "")], "on", "FAIL confinement"),
    ("no_new_privs not set", [("bridge/iso.h", '    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return ki_fail("no_new_privs");\n', "")], "on", "FAIL"),
    ("isolation skipped, report still says on", [("main.src", "    if iso_state == \"on\" {\n        bad := enter_isolation(cfg, out)", "    if false {\n        bad := enter_isolation(cfg, out)")], "on", "FAIL confinement"),
    ("seccomp not installed", [("bridge/iso.h", "    return ki_seccomp_install();", "    return 0;")], "on", "FAIL confinement"),
]

CLI = [  # name, planted changes, spec.py group, words the failure must hold
    ("--isolate takes any value", [("main.src", '            if val != "on" && val != "off" { refuse(out, "usage", "--isolate takes on or off") }\n', "")], "errors", "FAIL"),
    ("host-egress flags allowed under isolation", [("main.src", '        if iso_state == "on" { refuse(out, "usage", "--tcp-allow, --net-public and --dns reach the host network, so they need --isolate off") }\n', "")], "errors", "FAIL"),
    ("isolation off by default", [("main.src", 'var iso_state = "on"', 'var iso_state = "off"')], "errors", "FAIL"),
    ("command line length unchecked", [("vmm.src", '    if len(cfg.cmdline) > k.cmdline_max || len(cfg.cmdline) > 2047 { res = blank("usage", "command line too long")  return }\n', "")], "errors", "FAIL"),
    ("memory upper bound removed", [("vmm.src", "if cfg.ram < 0x2000000 || cfg.ram > 0xc0000000 {", "if cfg.ram < 0x2000000 {")], "errors", "FAIL"),
    ("unknown option accepted", [("main.src", '        else if a[i] != "--report" { refuse(out, "usage", "unknown option " + a[i]) }\n', "")], "errors", "FAIL"),
]

def cli_bugs(first, last):
    """Each planted bug must make tests/cli/spec.py fail (no guest needed for most)."""
    for name, changes, group, words in CLI[first:last]:
        with tempfile.TemporaryDirectory() as d:
            (f, old, new), more = changes[0], changes[1:]
            t = copy_with(d, f, old, new, more)
            try:
                r = subprocess.run([sys.executable, "-B", "tests/cli/spec.py", d + "/out", group], cwd=t, capture_output=True, text=True, timeout=20)
                fails = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("FAIL")]
                ok = r.returncode != 0 and bool(fails) and fails[0].startswith(words)
            except subprocess.TimeoutExpired:
                fails, ok = ["(spec.py did not end in 20 s)"], False
            print("%-7s %-44s %s" % ("caught" if ok else "MISSED", name, (fails or ["no FAIL line"])[0][:140]))
            if not ok:
                sys.exit(1)
    sys.exit(0)

def mdisk_bugs(fetched, first, last, table=None, script="tests/linux/mdisk.sh", kind="mdisk"):
    """Each planted bug must make its case of the script fail with the named words."""
    table = MDISK if table is None else table
    for name, changes, case, words in table[first:last]:
        with tempfile.TemporaryDirectory() as d:
            (f, old, new), more = changes[0], changes[1:]
            try:
                t = copy_with(d, f, old, new, more)
            except SystemExit as e:
                print("MISSED  %-44s %s" % (name, e))
                sys.exit(1)
            try:
                r = subprocess.run(["bash", script, d + "/out", fetched] + case.split(), cwd=t, capture_output=True, text=True, timeout=24)
                fails = [l for l in (r.stdout + r.stderr).splitlines() if l.startswith("FAIL")]
                ok = r.returncode != 0 and fails and fails[0].startswith(words)
            except subprocess.TimeoutExpired:
                r, fails, ok = subprocess.CompletedProcess([], -9), ["(%s did not end in 24 s: the case does not bound its run)" % script], False
            print("%-7s %-44s %s" % ("caught" if ok else "MISSED", name, (fails or ["exit %d, no FAIL line" % r.returncode])[0][:120]))
            if not ok:
                sys.exit(1)
    print("%d caught (%s mutants %d to %d of %d)" % (len(table[first:last]), kind, first, min(last, len(table)) - 1, len(table)))
    sys.exit(0)

# one shape for all three: name, file, original, planted, test script, group, case
SETS = {
    "net": [(n, f, o, p, "tests/test.py", g, c) for n, f, o, p, g, c in NET],
    "disk": [(n, f, o, p, "tests/disk/test.py", g, c) for n, f, o, p, c, g in DISK],
    "serial": [(n, f, o, p, "tests/serial/test.py", None, c) for n, f, o, p, c in SERIAL],
    "tcp": [(n, f, o, p, "tests/tcp/segments.py", c, c) for n, f, o, p, c in TCP],
}

LONG = [  # name, file, original, planted, long-run case that must fail
    ("stop signal ignored", "vmm", 'if asked == 0 || r.status != "" { return }', 'if asked >= 0 { return }', "stop TERM"),
    ("grace never ends", "vmm", "} else if now_ms() >= r.stop_until {", "} else if false {", "stop TERM"),
    ("second signal ignored", "vmm", "} else if asked >= 2 {", "} else if asked >= 200 {", "stop-more"),
    ("stop reported as success", "vmm", 'r.status = "stopped"\n        r.detail = "stop requested"', 'r.status = "ok"\n        r.detail = "stop requested"', "stop TERM"),
    ("stdin read without arena", "host", "        arena {\n            chunk := read_bytes(0)", "        if true {\n            chunk := read_bytes(0)", "writes"),
    ("console line without arena", "vmm", "        arena {\n            text := replace", "        if true {\n            text := replace", "console"),
    ("stdout written by the main thread", "vmm", "hs(h, hs_writing(), r.buf_len)\n        to := h.output\n        arena { to <- ptr_bytes(buf, r.buf_len) }", "arena { _ := write_bytes(1, ptr_bytes(buf, r.buf_len)) }", "stalled"),
    ("input not held back", "host", "if going { _ := <-more }", "if going == false { _ := <-more }", "held"),
    ("disk request without arena", "blk", "        arena {\n            head := peek_u16", "        if true {\n            head := peek_u16", "flushes"),
]

def long_bug(work, i):
    name, f, old, new, case = LONG[i]
    # escape() is only allowed inside an arena
    more = [("vmm.src", "r.detail = escape(text)", "r.detail = text")] if name == "console line without arena" else []
    if name == "disk request without arena":
        more = [("blk.src", "d.broken = escape(why)", "d.broken = why")]
    with tempfile.TemporaryDirectory() as d:
        t = copy_with(d, f + ".src", old, new, more)
        r = subprocess.run([sys.executable, "-B", "tests/long/run.py", os.path.abspath(work), d + "/out"] + case.split(), cwd=t, capture_output=True, text=True, timeout=26)
        text = " ".join((r.stdout + r.stderr).split())
        ok = r.returncode != 0 and "FAIL" in text
        print("%-7s %-36s %s" % ("caught" if ok else "MISSED", name, text[:220]))
    sys.exit(0 if ok else 1)

def copy_with(d, f, old, new, more=()):
    """A copy of the repo with the bug planted, built into d/out."""
    t = os.path.join(d, "repo")
    os.makedirs(t)
    for name in ("src", "bridge", "tests", "tools"):
        shutil.copytree(os.path.join(root, name), os.path.join(t, name), ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("bridge.h", "build.sh"):
        shutil.copy2(os.path.join(root, name), os.path.join(t, name))
    for f, old, new in [(f, old, new)] + list(more):
        if f.endswith(".src"):
            f = "src/" + f
        s = open(os.path.join(t, f)).read()
        if s.count(old) != 1:
            raise SystemExit("planting text found %d times in %s" % (s.count(old), f))
        open(os.path.join(t, f), "w").write(s.replace(old, new))
    b = subprocess.run(["./build.sh", d + "/out"], cwd=t, capture_output=True, text=True, timeout=25)
    if b.returncode:
        raise SystemExit("did not build: " + b.stderr[-600:])
    return t

def run(cmd, cwd, limit, env=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=limit, env=env)
    return r.returncode, ((r.stdout + r.stderr).strip().splitlines() or ["?"])[0]

def one(m):
    name, f, old, new, script, group, case = m
    with tempfile.TemporaryDirectory() as d:
        try:
            t = copy_with(d, f, old, new)
        except SystemExit as e:
            return name, False, str(e)
        code, line = run([sys.executable, "-B", script, d + "/out"] + ([group] if group else []), t, 26)
        return name, code != 0 and line.startswith("FAIL %s:" % case), line[:105]

def leak(work, how):
    work = os.path.abspath(work)
    with tempfile.TemporaryDirectory() as d:
        t = copy_with(d, *LEAK)
        env = None
        if how == "frames":
            cmd, want = [sys.executable, "-B", "tests/test.py", d + "/out", "frames"], "FAIL no-network-calls:"
        elif how == "blocked":
            # isolation on (the default): the leak must not get out
            cmd = [sys.executable, "-B", "tests/linux/ntest.py", work, d + "/out", "canary"]
            code, line = run(cmd, t, 27)
            ok = code == 0 and line.startswith("PASS canary:")
            print("%-7s planted leak, blocked by isolation: %s" % ("caught" if ok else "MISSED", line[:230]))
            sys.exit(0 if ok else 1)
        else:
            # the detectors are under test, so isolation must not stop the leak first
            cmd, want = [sys.executable, "-B", "tests/linux/ntest.py", work, d + "/out", how], "FAIL %s:" % how
            env = dict(os.environ, NTEST_ISOLATE="off")
        code, line = run(cmd, t, 27, env)
        word = {"frames": "network calls [", "trace": "network calls [", "canary": "A CANARY HEARD"}[how]
        ok = code != 0 and line.startswith(want) and word in line
        print("%-7s planted leak, seen by %s: %s" % ("caught" if ok else "MISSED", how, line[:230]))
        sys.exit(0 if ok else 1)

def leak_unlisted(work, how):
    with tempfile.TemporaryDirectory() as d:
        t = copy_with(d, *UNLISTED)
        r = subprocess.run([sys.executable, "-B", "tests/tcp/evidence.py", os.path.abspath(work), d + "/out", how], cwd=t, capture_output=True, text=True, timeout=27)
        text = (r.stdout + r.stderr).strip()
        word = {"trace": "FAIL trace:", "canary": "A CANARY HEARD"}[how]
        ok = r.returncode != 0 and word in text and (how != "trace" or "unlisted" in text or "connect(" in text)
        print("%-7s unlisted-connect leak, seen by %s: %s" % ("caught" if ok else "MISSED", how, " ".join(text.split())[:260]))
        sys.exit(0 if ok else 1)

def dns_bugs(work, first, last):
    done = []
    for name, edits, cmd, words in DNS[first:last]:
        with tempfile.TemporaryDirectory() as d:
            t = copy_with(d, *edits[0], more=edits[1:])
            if cmd.startswith("parser "):
                argv = ["tests/dns/parser.py", cmd.split()[1]]
            else:
                argv = ["tests/dns/net.py", os.path.abspath(work), d + "/out"] + cmd.split()
            r = subprocess.run([sys.executable, "-B"] + argv, cwd=t, capture_output=True, text=True, timeout=24)
            text = " ".join((r.stdout + r.stderr).split())
            ok = r.returncode != 0 and all(w in text for w in words)
            done.append(ok)
            print("%-7s %-34s %s" % ("caught" if ok else "MISSED", name, text[:170]))
    print("%d/%d caught (dns mutants %d to %d of %d)" % (sum(done), len(done), first, first + len(done) - 1, len(DNS)))
    sys.exit(0 if done and all(done) else 1)

def dns_stray(work, layers):
    """the outer block against a spore that also sends UDP elsewhere"""
    with tempfile.TemporaryDirectory() as d:
        t = copy_with(d, *STRAY)
        r = subprocess.run([sys.executable, "-B", "tests/dns/net.py", os.path.abspath(work), d + "/out", "outer", layers], cwd=t, capture_output=True, text=True, timeout=24)
        print((r.stdout + r.stderr).strip().splitlines()[-1][:300])
        sys.exit(r.returncode)

# without CPUID's hypervisor bit the guest must be seen not to know it is a VM
HV = ("vmm.src", '            if leaf == 1 { poke_u32(e, ks_const("cpuid.ecx"), peek_u32(e, ks_const("cpuid.ecx")) | 0x80000000) }\n', "")
def hv_bug(work):
    with tempfile.TemporaryDirectory() as d:
        t = copy_with(d, *HV)
        r = subprocess.run([sys.executable, "-B", "tests/linux/hv.py", os.path.abspath(work), d + "/out"], cwd=t, capture_output=True, text=True, timeout=24)
        text = " ".join((r.stdout + r.stderr).split())
        ok = r.returncode != 0 and "FAIL hv:" in text
        print("%-7s hypervisor bit not set: %s" % ("caught" if ok else "MISSED", text[:230]))
        sys.exit(0 if ok else 1)

if sys.argv[1] == "hv":
    hv_bug(sys.argv[2])
if sys.argv[1] == "dns":
    dns_bugs(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
if sys.argv[1] == "dns-stray":
    dns_stray(sys.argv[2], sys.argv[3])
def block_bugs(work, first, last):
    done = []
    for name, edits, cmd, words in BLOCK[first:last]:
        with tempfile.TemporaryDirectory() as d:
            t = copy_with(d, *edits[0], more=edits[1:])
            if cmd == "table":
                argv = ["tests/block/table.py", d + "/out"]
            else:
                argv = ["tests/block/net.py", os.path.abspath(work), d + "/out"] + cmd.split()
            r = subprocess.run([sys.executable, "-B"] + argv, cwd=t, capture_output=True, text=True, timeout=24)
            text = " ".join((r.stdout + r.stderr).split())
            ok = r.returncode != 0 and all(w in text for w in words)
            done.append(ok)
            print("%-7s %-36s %s" % ("caught" if ok else "MISSED", name, text[:170]))
    print("%d/%d caught (block mutants %d to %d of %d)" % (sum(done), len(done), first, first + len(done) - 1, len(BLOCK)))
    sys.exit(0 if done and all(done) else 1)

if sys.argv[1] == "block":
    block_bugs(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
def linux_bugs(work, first, last):
    done = []
    for name, f, old, new, cmd, words in TCP_LINUX[first:last]:
        with tempfile.TemporaryDirectory() as d:
            t = copy_with(d, f, old, new)
            r = subprocess.run([sys.executable, "-B", cmd[0], os.path.abspath(work), d + "/out"] + cmd[1:], cwd=t, capture_output=True, text=True, timeout=27)
            text = " ".join((r.stdout + r.stderr).split())
            ok = r.returncode != 0 and "FAIL" in text and words in text
            done.append(ok)
            print("%-7s %-36s %s" % ("caught" if ok else "MISSED", name, text[:200]))
    sys.exit(0 if done and all(done) else 1)

if sys.argv[1] == "cli":
    cli_bugs(int(sys.argv[2]), int(sys.argv[3]))
if sys.argv[1] == "iso":
    mdisk_bugs(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), ISO, "tests/iso/props.sh", "iso")
if sys.argv[1] == "mdisk":
    mdisk_bugs(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
if sys.argv[1] == "leak":
    leak(sys.argv[2], sys.argv[3])
if sys.argv[1] == "leak-unlisted":
    leak_unlisted(sys.argv[2], sys.argv[3])
if sys.argv[1] == "tcp-linux":
    linux_bugs(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
if sys.argv[1] == "long":
    long_bug(sys.argv[2], int(sys.argv[3]))
M = SETS[sys.argv[1]]
a, z = int(sys.argv[2]), int(sys.argv[3])
with concurrent.futures.ThreadPoolExecutor(3) as ex:
    res = list(ex.map(one, M[a:z]))
for name, ok, why in res: print("%-7s %-36s %s" % ("caught" if ok else "MISSED", name, why))
print("%d/%d caught (%s mutants %d to %d of %d)" % (sum(r[1] for r in res), len(res), sys.argv[1], a, a + len(res) - 1, len(M)))
sys.exit(0 if res and all(r[1] for r in res) else 1)
