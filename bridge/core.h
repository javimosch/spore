/* The C bridge: system calls, kernel constants and the one thing that needs
 * volatile and a signal handler (the deadline). No VM logic belongs here. */
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef sigev_notify_thread_id
#define sigev_notify_thread_id _sigev_un._tid
#endif

static long long kh_open(const char *path) {
    int fd = open(path, O_RDWR | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}
static long long kh_close(long long fd) { return close((int)fd) < 0 ? -errno : 0; }
static long long kh_ioctl(long long fd, long long req, long long arg) {
    int r = ioctl((int)fd, (unsigned long)req, (unsigned long)arg);
    return r < 0 ? -errno : r;
}
/* fd < 0 asks for anonymous memory. Returns 0 on failure. */
static long long kh_mmap(long long fd, long long size) {
    void *p = mmap(NULL, (size_t)size, PROT_READ | PROT_WRITE,
                   fd < 0 ? MAP_PRIVATE | MAP_ANONYMOUS : MAP_SHARED, (int)fd, 0);
    return p == MAP_FAILED ? 0 : (long long)(intptr_t)p;
}
static long long kh_munmap(long long p, long long size) {
    return munmap((void *)(intptr_t)p, (size_t)size) < 0 ? -errno : 0;
}
static const char *kh_error(long long negerrno) { return strerror((int)-negerrno); }

/* Values come from <linux/kvm.h>, so none is typed by hand in MFL. */
static long long kh_const(const char *n) {
#define C(name, value) if (strcmp(n, name) == 0) return (long long)(value);
    C("GET_API_VERSION", KVM_GET_API_VERSION) C("CHECK_EXTENSION", KVM_CHECK_EXTENSION)
    C("CAP_IMMEDIATE_EXIT", KVM_CAP_IMMEDIATE_EXIT)
    C("CREATE_VM", KVM_CREATE_VM) C("SET_TSS_ADDR", KVM_SET_TSS_ADDR)
    C("SET_USER_MEMORY_REGION", KVM_SET_USER_MEMORY_REGION)
    C("CREATE_VCPU", KVM_CREATE_VCPU) C("GET_VCPU_MMAP_SIZE", KVM_GET_VCPU_MMAP_SIZE)
    C("GET_SREGS", KVM_GET_SREGS) C("SET_SREGS", KVM_SET_SREGS) C("SET_REGS", KVM_SET_REGS)
    C("RUN", KVM_RUN)
    C("EXIT_IO", KVM_EXIT_IO) C("EXIT_HLT", KVM_EXIT_HLT) C("EXIT_MMIO", KVM_EXIT_MMIO)
    C("EXIT_SHUTDOWN", KVM_EXIT_SHUTDOWN) C("EXIT_FAIL_ENTRY", KVM_EXIT_FAIL_ENTRY)
    C("EXIT_INTERNAL_ERROR", KVM_EXIT_INTERNAL_ERROR) C("IO_OUT", KVM_EXIT_IO_OUT)
    C("EINTR", EINTR)
    C("region.size", sizeof(struct kvm_userspace_memory_region))
    C("region.slot", offsetof(struct kvm_userspace_memory_region, slot))
    C("region.guest_phys_addr", offsetof(struct kvm_userspace_memory_region, guest_phys_addr))
    C("region.memory_size", offsetof(struct kvm_userspace_memory_region, memory_size))
    C("region.userspace_addr", offsetof(struct kvm_userspace_memory_region, userspace_addr))
    C("sregs.size", sizeof(struct kvm_sregs))
    C("sregs.cs.base", offsetof(struct kvm_sregs, cs.base))
    C("sregs.cs.selector", offsetof(struct kvm_sregs, cs.selector))
    C("regs.size", sizeof(struct kvm_regs))
    C("regs.rip", offsetof(struct kvm_regs, rip))
    C("regs.rflags", offsetof(struct kvm_regs, rflags))
    C("run.exit_reason", offsetof(struct kvm_run, exit_reason))
    C("run.io.direction", offsetof(struct kvm_run, io.direction))
    C("run.io.size", offsetof(struct kvm_run, io.size))
    C("run.io.port", offsetof(struct kvm_run, io.port))
    C("run.io.count", offsetof(struct kvm_run, io.count))
    C("run.io.data_offset", offsetof(struct kvm_run, io.data_offset))
    C("run.mmio.phys_addr", offsetof(struct kvm_run, mmio.phys_addr))
#undef C
    abort(); /* a misspelled name must never become a silent 0 */
}

/* Deadline: a per-thread timer. The handler sets immediate_exit, so a signal
 * that lands just before KVM_RUN still stops it; the timer repeats too. */
static struct kvm_run *volatile kh_active;
static volatile sig_atomic_t kh_fired;
static timer_t kh_timer;

static void kh_on_timer(int sig) {
    (void)sig;
    struct kvm_run *r = kh_active;
    if (r) { kh_fired = 1; ((volatile struct kvm_run *)r)->immediate_exit = 1; }
}
static long long kh_deadline_start(long long run, long long ms) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kh_on_timer; /* no SA_RESTART: KVM_RUN must return EINTR */
    if (sigaction(SIGRTMIN + 3, &sa, NULL) < 0) return -errno;
    struct sigevent ev;
    memset(&ev, 0, sizeof ev);
    ev.sigev_notify = SIGEV_THREAD_ID;
    ev.sigev_signo = SIGRTMIN + 3;
    ev.sigev_notify_thread_id = (pid_t)syscall(SYS_gettid);
    kh_fired = 0;
    kh_active = (struct kvm_run *)(intptr_t)run;
    if (timer_create(CLOCK_MONOTONIC, &ev, &kh_timer) < 0) return -errno;
    struct itimerspec it;
    it.it_value.tv_sec = ms / 1000;
    it.it_value.tv_nsec = (ms % 1000) * 1000000;
    it.it_interval.tv_sec = 0;
    it.it_interval.tv_nsec = 5000000;
    if (timer_settime(kh_timer, 0, &it, NULL) < 0) { int e = errno; timer_delete(kh_timer); return -e; }
    return 0;
}
static long long kh_deadline_fired(void) { return kh_fired; }
static void kh_deadline_stop(void) { kh_active = NULL; timer_delete(kh_timer); }
