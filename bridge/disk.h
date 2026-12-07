/* kvm-linux's bridge plus system calls on ONE open disk file, and constants.
 * What counts as an acceptable disk, and every device rule, is decided in MFL. */
#include "linux.h"
#include <linux/virtio_blk.h>
#include <linux/virtio_config.h>
#include <linux/virtio_mmio.h>
#include <linux/virtio_ring.h>
#include <sys/file.h>
#include <sys/stat.h>

/* O_NOFOLLOW refuses a symbolic link; O_NONBLOCK stops a FIFO from hanging us */
static long long kd_open(const char *path, long long readonly) {
    int fd = open(path, (readonly ? O_RDONLY : O_RDWR) | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}
static long long kd_is_regular(long long fd) {
    struct stat st;
    return fstat((int)fd, &st) == 0 && S_ISREG(st.st_mode);
}
static long long kd_size(long long fd) {
    struct stat st;
    return fstat((int)fd, &st) < 0 ? -errno : (long long)st.st_size;
}
static long long kd_lock(long long fd, long long exclusive) {
    /* Process death — especially a SIGKILLed supervisor whose confined child
       exits on a death pipe — releases locks asynchronously: teardown of a
       KVM process takes milliseconds the kernel does not owe anyone. A lock
       that is genuinely held never frees, so a bounded retry window only
       delays a true refusal by ~300 ms while absorbing teardown races. */
    int op = (exclusive ? LOCK_EX : LOCK_SH) | LOCK_NB;
    for (int tries = 0; tries < 30; tries++) {
        if (flock((int)fd, op) == 0) return 0;
        if (errno != EWOULDBLOCK && errno != EAGAIN) return -errno;
        struct timespec ts = {0, 10000000};
        nanosleep(&ts, NULL);
    }
    return -EAGAIN;
}
/* the whole range or an error: a short transfer is never reported as success */
static long long kd_pread(long long fd, long long mem, long long n, long long off) {
    char *p = (char *)(intptr_t)mem;
    long long done = 0;
    while (done < n) {
        ssize_t r = pread((int)fd, p + done, (size_t)(n - done), (off_t)(off + done));
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return -errno;
        if (r == 0) return -EIO;
        done += r;
    }
    return 0;
}
static long long kd_pwrite(long long fd, long long mem, long long n, long long off) {
    const char *p = (const char *)(intptr_t)mem;
    long long done = 0;
    while (done < n) {
        ssize_t r = pwrite((int)fd, p + done, (size_t)(n - done), (off_t)(off + done));
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return r < 0 ? -errno : -EIO;
        done += r;
    }
    return 0;
}
static long long kd_fdatasync(long long fd) { return fdatasync((int)fd) < 0 ? -errno : 0; }
static long long kd_dup(long long fd) { int d = fcntl((int)fd, F_DUPFD_CLOEXEC, 100); return d < 0 ? -errno : d; }

static long long kv_const(const char *n) {
#define C(name, value) if (strcmp(n, name) == 0) return (long long)(value);
    C("mmio.phys_addr", offsetof(struct kvm_run, mmio.phys_addr))
    C("mmio.data", offsetof(struct kvm_run, mmio.data))
    C("mmio.len", offsetof(struct kvm_run, mmio.len))
    C("mmio.is_write", offsetof(struct kvm_run, mmio.is_write))
    C("MAGIC", VIRTIO_MMIO_MAGIC_VALUE) C("VERSION", VIRTIO_MMIO_VERSION)
    C("DEVICE_ID", VIRTIO_MMIO_DEVICE_ID) C("VENDOR_ID", VIRTIO_MMIO_VENDOR_ID)
    C("DEVICE_FEATURES", VIRTIO_MMIO_DEVICE_FEATURES) C("DEVICE_FEATURES_SEL", VIRTIO_MMIO_DEVICE_FEATURES_SEL)
    C("DRIVER_FEATURES", VIRTIO_MMIO_DRIVER_FEATURES) C("DRIVER_FEATURES_SEL", VIRTIO_MMIO_DRIVER_FEATURES_SEL)
    C("QUEUE_SEL", VIRTIO_MMIO_QUEUE_SEL) C("QUEUE_NUM_MAX", VIRTIO_MMIO_QUEUE_NUM_MAX)
    C("QUEUE_NUM", VIRTIO_MMIO_QUEUE_NUM) C("QUEUE_READY", VIRTIO_MMIO_QUEUE_READY)
    C("QUEUE_NOTIFY", VIRTIO_MMIO_QUEUE_NOTIFY) C("INTERRUPT_STATUS", VIRTIO_MMIO_INTERRUPT_STATUS)
    C("INTERRUPT_ACK", VIRTIO_MMIO_INTERRUPT_ACK) C("STATUS", VIRTIO_MMIO_STATUS)
    C("DESC_LOW", VIRTIO_MMIO_QUEUE_DESC_LOW) C("DESC_HIGH", VIRTIO_MMIO_QUEUE_DESC_HIGH)
    C("AVAIL_LOW", VIRTIO_MMIO_QUEUE_AVAIL_LOW) C("AVAIL_HIGH", VIRTIO_MMIO_QUEUE_AVAIL_HIGH)
    C("USED_LOW", VIRTIO_MMIO_QUEUE_USED_LOW) C("USED_HIGH", VIRTIO_MMIO_QUEUE_USED_HIGH)
    C("CONFIG_GENERATION", VIRTIO_MMIO_CONFIG_GENERATION) C("CONFIG", VIRTIO_MMIO_CONFIG)
    C("F_RO", VIRTIO_BLK_F_RO) C("F_FLUSH", VIRTIO_BLK_F_FLUSH) C("F_VERSION_1", VIRTIO_F_VERSION_1)
    C("T_IN", VIRTIO_BLK_T_IN) C("T_OUT", VIRTIO_BLK_T_OUT) C("T_FLUSH", VIRTIO_BLK_T_FLUSH)
    C("T_GET_ID", VIRTIO_BLK_T_GET_ID)
    C("S_OK", VIRTIO_BLK_S_OK) C("S_IOERR", VIRTIO_BLK_S_IOERR) C("S_UNSUPP", VIRTIO_BLK_S_UNSUPP)
    C("DESC_F_NEXT", VRING_DESC_F_NEXT) C("DESC_F_WRITE", VRING_DESC_F_WRITE)
    C("DESC_F_INDIRECT", VRING_DESC_F_INDIRECT)
    C("DRIVER_OK", VIRTIO_CONFIG_S_DRIVER_OK) C("FEATURES_OK", VIRTIO_CONFIG_S_FEATURES_OK)
#undef C
    abort();
}
