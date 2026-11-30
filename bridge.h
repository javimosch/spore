/* kvm-disk's bridge plus constants for the network card. No new code: the
 * network has no system calls at all. */
#include "bridge/disk.h"
#include <linux/virtio_net.h>

static long long kn_const(const char *n) {
#define C(name, value) if (strcmp(n, name) == 0) return (long long)(value);
    C("F_MAC", VIRTIO_NET_F_MAC)
#undef C
    abort();
}
