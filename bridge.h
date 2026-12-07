#define _GNU_SOURCE
/* kvm-disk's bridge plus constants for the network card. No networking code in
 * C: sockets are MFL's. */
#include "bridge/disk.h"
#include "bridge/stop.h"
#include "bridge/iso.h"
#include <linux/virtio_net.h>
#include <sys/random.h>

/* 32 random bits for an initial TCP sequence number. machin's rand_bytes would
 * link OpenSSL. */
static long long kn_random32(void) {
    unsigned int v = 0;
    if (getrandom(&v, sizeof v, 0) != sizeof v) abort();
    return (long long)v;
}

static long long kn_const(const char *n) {
#define C(name, value) if (strcmp(n, name) == 0) return (long long)(value);
    C("F_MAC", VIRTIO_NET_F_MAC)
#undef C
    abort();
}
