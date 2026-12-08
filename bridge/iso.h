/* Native process isolation for spore: one process, no helper, no daemon.
 *
 * ki_begin() runs while the process is still single-threaded: it scrubs the
 * inherited environment, closes inherited descriptors, enters fresh user/
 * mount/ipc/uts/pid namespaces and forks. The parent becomes a bare reaper
 * that forwards stop signals and the exit status; the child assembles a
 * minimal rootfs on a tmpfs with ki_bind() per explicit file, and ki_finish()
 * pivots into it, drops every capability, sets no_new_privs and installs a
 * seccomp allowlist. No VM logic belongs here.
 */
#define _GNU_SOURCE
#include <sched.h>
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static char ki_where_buf[96];
static const char *ki_where(void) { return ki_where_buf; }
static void ki_step(const char *s) {
    snprintf(ki_where_buf, sizeof ki_where_buf, "%s", s);
}
static long long ki_fail(const char *s) {
    ki_step(s);
    return -errno;
}

/* The whole environment is spore's caller's business, not the guest's. Each
   string is overwritten in place (which is what /proc/self/environ reads),
   then the array is emptied. */
static void ki_scrub_env(void) {
    extern char **environ;
    if (!environ) return;
    for (char **e = environ; *e; e++) {
        size_t n = strlen(*e);
        memset(*e, 0, n);
    }
    clearenv();
}

/* mkdir -p, for the parent chain of a bind target inside the new root. */
static int ki_mkdirs(const char *path, mode_t mode) {
    char tmp[2300];
    size_t n = strlen(path);
    if (n >= sizeof tmp) { errno = ENAMETOOLONG; return -1; }
    strcpy(tmp, path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
        *p = '/';
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

/* Lexically normalize a path to absolute form (no symlink resolution): the
   same string inside and outside the jail must resolve to the same file. */
static void ki_abspath(const char *in, const char *cwd, char *out, size_t outsz) {
    char joined[2048];
    if (in[0] == '/') snprintf(joined, sizeof joined, "%s", in);
    else snprintf(joined, sizeof joined, "%s/%s", cwd, in);
    char *parts[256];
    int n = 0;
    char copy[2048];
    snprintf(copy, sizeof copy, "%s", joined);
    char *save = NULL;
    for (char *tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0) continue;
        if (strcmp(tok, "..") == 0) { if (n > 0) n--; continue; }
        if (n < 255) parts[n++] = tok;
    }
    char *o = out;
    size_t left = outsz;
    if (left > 1) { *o++ = '/'; left--; }
    for (int i = 0; i < n; i++) {
        int w = snprintf(o, left, "%s%s", parts[i], i + 1 < n ? "/" : "");
        if (w < 0 || (size_t)w >= left) break;
        o += w;
        left -= (size_t)w;
    }
    if (n == 0 && outsz > 1) { out[0] = '/'; out[1] = 0; }
}

static char ki_stage_dir[1100];
static char ki_cwd[1024];
static uid_t ki_outer_uid;
static gid_t ki_outer_gid;

/* Read back the locked mount flags of a bind target: user namespaces force
   nosuid/nodev on binds of host filesystems and lock them, so a read-only
   remount must keep them (the trick cell learned on older kernels). */
static unsigned long ki_mount_flags_of(const char *target) {
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return 0;
    char line[2048];
    size_t tl = strlen(target);
    unsigned long flags = 0;
    while (fgets(line, sizeof line, f)) {
        char *p = line;
        int field = 0;
        char *mp = NULL, *opts = NULL;
        while (*p && field < 9) {
            while (*p == ' ') p++;
            char *start = p;
            while (*p && *p != ' ') p++;
            field++;
            if (field == 5) mp = start;
            if (field == 6) {
                opts = start;
                char savec = *p;
                *p = 0;
                if (mp && strncmp(mp, target, tl) == 0 && (mp[tl] == ' ' || mp[tl] == 0)) {
                    if (strstr(opts, "nosuid")) flags |= MS_NOSUID;
                    if (strstr(opts, "nodev")) flags |= MS_NODEV;
                    if (strstr(opts, "noexec")) flags |= MS_NOEXEC;
                }
                *p = savec;
                break;
            }
            if (*p) p++;
        }
        if (flags) break;
    }
    fclose(f);
    return flags;
}

/* ---- the reaper parent ------------------------------------------------ */

static pid_t ki_kid;
static int ki_dp[2] = {-1, -1};

/* Blocks on the death pipe inside the confined child; when the reaper dies
   for any reason — including SIGKILL, which cannot be forwarded — the write
   end closes, read hits EOF, and the whole confined process group exits. */
static void *ki_deathwatch(void *unused) {
    char b;
    while (read(ki_dp[0], &b, 1) > 0) {}
    syscall(SYS_exit_group, 137);
    return NULL;
}

/* The staging directory is made on the host's /tmp, but after pivot_root
   neither the reaper nor the child can see it again (they share one mount
   namespace). A janitor left outside every namespace removes it once the
   last holder of the janitor pipe (reaper and child) is gone, however they
   ended, SIGKILL included. Double-forked into its own session so a signal to
   the caller's process group does not stop it; it holds no other descriptor,
   so the caller's pipes see EOF on time. (spore-mtl) */
static int ki_janitor(void) {
    int jp[2];
    if (pipe2(jp, O_CLOEXEC) != 0) return -1;
    pid_t p = fork();
    if (p < 0) { close(jp[0]); close(jp[1]); return -1; }
    if (p == 0) {
        if (fork() != 0) _exit(0);
        setsid();
        for (int fd = 0; fd < 1024; fd++) if (fd != jp[0]) close(fd);
        char b;
        for (;;) {
            ssize_t n = read(jp[0], &b, 1);
            if (n == 0 || (n < 0 && errno != EINTR)) break;
        }
        rmdir(ki_stage_dir);
        _exit(0);
    }
    close(jp[0]);
    int st;
    while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}
    return 0; /* jp[1] stays open in this process and everything it forks */
}

static void ki_forward(int sig) {
    if (ki_kid > 0) kill(ki_kid, sig);
}

/* Never returns to MFL: forwards the three stop signals to the confined
   child, waits, and exits with the child's status as closely as waitpid
   can express it. */
static void ki_reap(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = ki_forward;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    int st = 0;
    for (;;) {
        if (waitpid(ki_kid, &st, 0) < 0) {
            if (errno == EINTR) continue;
            _exit(110);
        }
        if (WIFEXITED(st)) _exit(WEXITSTATUS(st));
        if (WIFSIGNALED(st)) {
            signal(WTERMSIG(st), SIG_DFL);
            kill(getpid(), WTERMSIG(st));
            _exit(128 + WTERMSIG(st));
        }
    }
}

/* Scrub, close, unshare, fork. In the child: uid/gid maps, private mounts,
   the staging tmpfs. In the parent: never returns. */
static long long ki_begin(void) {
    ki_step("start");
    ki_outer_uid = getuid();
    ki_outer_gid = getgid();
    if (!getcwd(ki_cwd, sizeof ki_cwd)) return ki_fail("cwd");

    ki_scrub_env();

#ifdef SYS_close_range
    if (syscall(SYS_close_range, 3, ~0u, 0) != 0 && errno != ENOSYS)
        return ki_fail("close_range");
#else
    for (int fd = 3; fd < 1024; fd++) close(fd);
#endif

    /* Death pipe: the reaper holds the write end without ever writing; the
       confined child reads. EOF means the reaper is gone, however it died —
       no race, unlike PR_SET_PDEATHSIG, and no namespace-init signal quirks. */
    snprintf(ki_stage_dir, sizeof ki_stage_dir, "/tmp/spore-iso-XXXXXX");
    if (!mkdtemp(ki_stage_dir)) return ki_fail("mkdir staging");
    if (ki_janitor() != 0) { int e = errno; rmdir(ki_stage_dir); errno = e; return ki_fail("janitor"); }

    if (pipe(ki_dp) != 0) return ki_fail("pipe");

    if (unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWIPC | CLONE_NEWUTS | CLONE_NEWPID) != 0)
        return ki_fail("unshare");

    /* The creator itself writes the maps: without CAP_SETUID that is the
       only write the kernel permits (rootless self-mapping), so it must
       happen in this process before the fork. Inside we are uid/gid 0. */
    char map[64];
    int fd = open("/proc/self/setgroups", O_WRONLY);
    if (fd >= 0) {
        if (write(fd, "deny", 4) < 0) { close(fd); return ki_fail("setgroups"); }
        close(fd);
    }
    snprintf(map, sizeof map, "0 %d 1", (int)ki_outer_uid);
    fd = open("/proc/self/uid_map", O_WRONLY);
    if (fd < 0 || write(fd, map, strlen(map)) < 0) {
        if (fd >= 0) close(fd);
        return ki_fail("uid_map");
    }
    close(fd);
    snprintf(map, sizeof map, "0 %d 1", (int)ki_outer_gid);
    fd = open("/proc/self/gid_map", O_WRONLY);
    if (fd < 0 || write(fd, map, strlen(map)) < 0) {
        if (fd >= 0) close(fd);
        return ki_fail("gid_map");
    }
    close(fd);

    ki_kid = fork();
    if (ki_kid < 0) return ki_fail("fork");
    if (ki_kid > 0) {
        close(ki_dp[0]);
        ki_reap(); /* never returns */
    }

    /* ---- confined child: pid 1 of the new pid namespace ---- */
    ki_kid = 0;
    /* A targeted signal reaches only the reaper, which forwards it; a
       process-group signal must not reach us twice, so leave the group. */
    setpgid(0, 0);
    /* if the reaper dies first, this process must not leak */
    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
    close(ki_dp[1]);
    ki_dp[1] = -1;
    pthread_t ki_dw;
    if (pthread_create(&ki_dw, NULL, ki_deathwatch, NULL) != 0)
        return ki_fail("deathwatch");
    pthread_detach(ki_dw);

    /* Nothing in here may propagate back to the caller's mount tree. */
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0)
        return ki_fail("MS_PRIVATE");

    if (mount("tmpfs", ki_stage_dir, "tmpfs", MS_NOSUID | MS_NODEV, "size=32m,mode=0755") != 0)
        return ki_fail("tmpfs root");

    char inner[1200];
    #define KI_INNER(p) (snprintf(inner, sizeof inner, "%s%s", ki_stage_dir, p), inner)
    if (ki_mkdirs(KI_INNER("/proc"), 0555) != 0) return ki_fail("mkdir proc");
    if (ki_mkdirs(KI_INNER("/dev"), 0755) != 0) return ki_fail("mkdir dev");
    if (ki_mkdirs(KI_INNER("/tmp"), 0755) != 0) return ki_fail("mkdir tmp");
    if (ki_mkdirs(KI_INNER("/.oldroot"), 0755) != 0) return ki_fail("mkdir oldroot");
    /* Scratch /tmp goes on BEFORE any bind: explicit files that live under
       /tmp must bind on top of it, never be shadowed by it. */
    if (mount("tmpfs", KI_INNER("/tmp"), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=16m") != 0)
        return ki_fail("mount tmp");
    ki_step("ready");
    return 0;
}

/* Bind one explicit file or device node at its normalized absolute path
   inside the new root. rw also means: create the source empty if missing
   (report/pcap outputs). A missing source otherwise is not an error here:
   the run must fail the way it always did, inside. */
static long long ki_bind(const char *path, long long rw) {
    ki_step("bind");
    char abs[2048];
    ki_abspath(path, ki_cwd, abs, sizeof abs);
    struct stat st;
    if (lstat(abs, &st) != 0) {
        /* rw 2 (an output: report, pcap) is created empty so it can be
           bound. Anything else missing stays missing: the run must fail
           the way it always did, inside. */
        if (rw != 2) { ki_step("ready"); return 0; }
        int fd = open(abs, O_WRONLY | O_CREAT, 0644);
        if (fd < 0) { ki_step("ready"); return 0; } /* bad output path: natural error inside */
        close(fd);
        if (lstat(abs, &st) != 0) { ki_step("ready"); return 0; }
    }
    if (rw == 2) rw = 1;
    char dst[2200];
    snprintf(dst, sizeof dst, "%s%s", ki_stage_dir, abs);
    char parents[2200];
    snprintf(parents, sizeof parents, "%s", dst);
    char *slash = strrchr(parents, '/');
    if (slash && slash != parents) {
        *slash = 0;
        if (ki_mkdirs(parents, 0755) != 0) return ki_fail("bind-parents");
    }
    if (S_ISLNK(st.st_mode)) {
        /* A symlink stays a symlink: spore refuses them itself (O_NOFOLLOW),
           and a bind would silently have become the target. */
        char target[2048];
        ssize_t tn = readlink(abs, target, sizeof target - 1);
        if (tn <= 0) return ki_fail("bind-readlink");
        target[tn] = 0;
        unlink(dst);
        if (symlink(target, dst) != 0) return ki_fail("bind-symlink");
        ki_step("ready");
        return 0;
    }
    if (S_ISDIR(st.st_mode)) {
        if (mkdir(dst, 0755) != 0 && errno != EEXIST) return ki_fail("bind-mkdir");
    } else {
        int fd = open(dst, O_WRONLY | O_CREAT | O_EXCL, 0644);
        if (fd >= 0) close(fd);
        else if (errno != EEXIST) return ki_fail("bind-target");
    }
    if (mount(abs, dst, NULL, MS_BIND, NULL) != 0)
        return ki_fail("bind-mount");
    if (!rw) {
        unsigned long locked = ki_mount_flags_of(dst);
        if (mount(NULL, dst, NULL, MS_BIND | MS_REMOUNT | MS_RDONLY | locked, NULL) != 0)
            return ki_fail("bind-ro");
    }
    ki_step("ready");
    return 0;
}

/* The seccomp allowlist: what the MFL runtime, the KVM bridge and one run
   need after setup. execve, mount, ptrace, sockets and friends are absent. */
static long long ki_seccomp_install(void) {
    static const int allowed[] = {
        __NR_read, __NR_write, __NR_readv, __NR_writev,
        __NR_pread64, __NR_pwrite64, __NR_lseek, __NR_ftruncate,
        __NR_openat, __NR_close, __NR_newfstatat, __NR_fstat, __NR_statx,
        __NR_faccessat, __NR_faccessat2, __NR_readlink, __NR_readlinkat, __NR_getcwd,
        __NR_dup, __NR_dup2, __NR_dup3, __NR_fcntl, __NR_flock,
        __NR_fsync, __NR_fdatasync, __NR_getdents64,
        __NR_mkdirat, __NR_unlinkat, __NR_renameat, __NR_renameat2,
        __NR_statfs, __NR_umask, __NR_fchmod, __NR_fchmodat, __NR_fchownat,
        __NR_mmap, __NR_munmap, __NR_mprotect, __NR_brk, __NR_mremap, __NR_madvise,
        __NR_clone, __NR_clone3, __NR_futex, __NR_set_robust_list, __NR_rseq, __NR_gettid,
        __NR_set_tid_address, __NR_arch_prctl,
        __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigreturn, __NR_sigaltstack,
        __NR_kill, __NR_tkill, __NR_tgkill, __NR_rt_sigqueueinfo, __NR_rt_tgsigqueueinfo,
        __NR_timer_create, __NR_timer_settime, __NR_timer_gettime, __NR_timer_delete,
        __NR_clock_gettime, __NR_clock_nanosleep, __NR_nanosleep, __NR_gettimeofday,
        __NR_ioctl,
        __NR_exit, __NR_exit_group,
        __NR_getpid, __NR_getppid, __NR_getuid, __NR_getgid, __NR_geteuid, __NR_getegid,
        __NR_getrandom, __NR_sched_yield, __NR_sched_getaffinity,
        __NR_pipe, __NR_pipe2, __NR_poll, __NR_ppoll, __NR_pselect6,
        __NR_epoll_create, __NR_epoll_create1, __NR_epoll_ctl, __NR_epoll_wait, __NR_epoll_pwait,
        __NR_eventfd, __NR_eventfd2, __NR_memfd_create
    };
    int n = (int)(sizeof allowed / sizeof allowed[0]);
    /* ld nr; then one jeq per syscall, each jumping ahead to the allow at the
       end. Layout: [0]=ld, [1..n]=jeq, [n+1]=ret EPERM, [n+2]=ret ALLOW.
       For jeq at index 1+k the allow target is n+2, so the jump is n-k. */
    struct sock_filter filter[1 + 128 + 2];
    if (n > 120) { errno = E2BIG; return ki_fail("seccomp-size"); }
    int i = 0;
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    for (int k = 0; k < n; k++) {
        unsigned char jump = (unsigned char)(n - k);
        filter[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned int)allowed[k], jump, 0);
    }
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    filter[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog prog = { .len = (unsigned short)i, .filter = filter };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog) != 0)
        return ki_fail("seccomp");
    ki_step("done");
    return 0;
}

/* Mount the jail's private /proc and scratch /tmp, pivot in, drop every
   capability, set no_new_privs, install the syscall allowlist. */
static long long ki_finish(void) {
    char inner[1200];
    #define KI_INNER2(p) (snprintf(inner, sizeof inner, "%s%s", ki_stage_dir, p), inner)

    /* A fresh /proc shows only the new pid namespace. Nested containers
       (docker masks /proc with locked over-mounts) forbid it; there the
       fallback is a recursive bind of the outer /proc — degraded process
       visibility, but the run's own metrics still work. */
    if (mount("proc", KI_INNER2("/proc"), "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL) != 0) {
        if (errno != EPERM ||
            mount("/proc", KI_INNER2("/proc"), NULL, MS_BIND | MS_REC, NULL) != 0)
            return ki_fail("mount proc");
    }
    if (chdir(ki_stage_dir) != 0) return ki_fail("chdir staging");
    if (syscall(SYS_pivot_root, ".", ".oldroot") != 0) return ki_fail("pivot_root");
    if (umount2("/.oldroot", MNT_DETACH) != 0) return ki_fail("umount old root");
    rmdir("/.oldroot");

    sethostname("spore", 5);
    if (chdir(ki_cwd) != 0) chdir("/");

    /* No capabilities remain, in or out of the namespace: the setup they
       were needed for is finished. Bounding set first, then all three. */
    for (int c = 0; c <= 40; c++) prctl(PR_CAPBSET_DROP, c, 0, 0, 0);
    struct { unsigned int version; int pid; } hdr = { 0x20080522, 0 };
    struct ki_cap_data { unsigned int effective, permitted, inheritable; } capd[2];
    memset(capd, 0, sizeof capd);
    if (syscall(SYS_capset, &hdr, capd) != 0) return ki_fail("capset");

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return ki_fail("no_new_privs");

    return ki_seccomp_install();
}
