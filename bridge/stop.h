/* A stop request: SIGTERM, SIGINT and SIGHUP are only counted here; what to do
 * about them is decided in MFL. SA_RESTART, so the signal fails no other call.
 * SIGINT or SIGHUP that the caller had ignored (nohup, a background job) stays
 * ignored. */
#include <signal.h>

static int kq_seen;

static void kq_on_signal(int sig) {
    (void)sig;
    __atomic_add_fetch(&kq_seen, 1, __ATOMIC_SEQ_CST);
}
static long long kq_install(void) {
    const int wanted[3] = { SIGTERM, SIGINT, SIGHUP };
    for (int i = 0; i < 3; i++) {
        struct sigaction old, sa;
        if (sigaction(wanted[i], NULL, &old) < 0) return -errno;
        if (wanted[i] != SIGTERM && old.sa_handler == SIG_IGN) continue;
        memset(&sa, 0, sizeof sa);
        sa.sa_handler = kq_on_signal;
        sa.sa_flags = SA_RESTART;
        if (sigaction(wanted[i], &sa, NULL) < 0) return -errno;
    }
    return 0;
}
static long long kq_count(void) { return __atomic_load_n(&kq_seen, __ATOMIC_SEQ_CST); }
