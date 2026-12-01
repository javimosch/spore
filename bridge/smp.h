/* kvm-llm's bridge plus ONE addition: stopping vCPU threads. A thread inside
 * KVM_RUN can only be reached by a signal, and immediate_exit must be set from
 * the handler so that a stop arriving just before KVM_RUN is not lost.
 * Which threads to stop, and when, is decided in MFL. */
#include "boot.h"
#include <pthread.h>

#define KT_MAX 64
static pthread_mutex_t kt_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_t kt_thread[KT_MAX];
static int kt_live[KT_MAX];
static volatile sig_atomic_t kt_flag[KT_MAX];
static __thread int kt_me = -1;
static __thread struct kvm_run *volatile kt_run;

static void kt_on_signal(int sig) {
    (void)sig;
    if (kt_me >= 0 && kt_run && kt_flag[kt_me]) ((volatile struct kvm_run *)kt_run)->immediate_exit = 1;
}
/* call only while no vCPU thread is running */
static long long kt_reset(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = kt_on_signal; /* no SA_RESTART */
    if (sigaction(SIGRTMIN + 4, &sa, NULL) < 0) return -errno;
    for (int i = 0; i < KT_MAX; i++) { kt_live[i] = 0; kt_flag[i] = 0; }
    return 0;
}
static void kt_enter(long long i, long long run) {
    pthread_mutex_lock(&kt_lock);
    kt_run = (struct kvm_run *)(intptr_t)run;
    kt_me = (int)i;
    kt_thread[i] = pthread_self();
    kt_live[i] = 1;
    if (kt_flag[i]) kt_run->immediate_exit = 1; /* stopped before we got here */
    pthread_mutex_unlock(&kt_lock);
}
/* after this the thread is never signalled and never touches its run area */
static void kt_leave(long long i) {
    pthread_mutex_lock(&kt_lock);
    kt_live[i] = 0;
    kt_me = -1;
    kt_run = NULL;
    pthread_mutex_unlock(&kt_lock);
}
static long long kt_stopping(long long i) {
    pthread_mutex_lock(&kt_lock);
    long long f = kt_flag[i];
    pthread_mutex_unlock(&kt_lock);
    return f;
}
static void kt_kick(long long i) {
    pthread_mutex_lock(&kt_lock);
    kt_flag[i] = 1;
    if (kt_live[i]) pthread_kill(kt_thread[i], SIGRTMIN + 4);
    pthread_mutex_unlock(&kt_lock);
}

static long long ks_const(const char *n) {
#define C(name, value) if (strcmp(n, name) == 0) return (long long)(value);
    C("EAGAIN", EAGAIN)
    C("cpuid.function", offsetof(struct kvm_cpuid_entry2, function))
    C("cpuid.ebx", offsetof(struct kvm_cpuid_entry2, ebx))
    C("cpuid.ecx", offsetof(struct kvm_cpuid_entry2, ecx))
    C("cpuid.edx", offsetof(struct kvm_cpuid_entry2, edx))
#undef C
    abort();
}
