/* tcpc IP PORT PLAN: a test client, run in the guest (and directly on a host to
 * make the reference). It sends "PLAN\n", does its half of the plan and prints
 * one line: bytes and FNV-1a of what it sent and got, and how reading ended.
 * PLAN is MODE:UP:DOWN (usage: tcpc IP PORT PLAN [COUNT]). Static, so it runs in a bare initramfs. */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static uint64_t fnv(uint64_t h, const unsigned char *p, size_t n) {
    while (n--) { h ^= *p++; h *= 1099511628211ULL; }
    return h;
}
/* byte i of the stream with this seed: no period that fits a buffer size */
static unsigned char pattern(uint64_t i, int seed) { return (unsigned char)((i * 31 + (i >> 8) * 7 + (i >> 16) + seed) & 255); }
static const char *why(int e) {
    return e == ECONNRESET ? "reset" : e == ECONNREFUSED ? "refused" : e == EPIPE ? "pipe" :
           e == ETIMEDOUT || e == EAGAIN ? "timeout" : e == ENETUNREACH || e == EHOSTUNREACH ? "unreachable" : strerror(e);
}

static int one(int argc, char **argv);
/* an optional COUNT runs the plan that many times, one connection after another */
int main(int argc, char **argv) {
    int n = argc == 5 ? atoi(argv[4]) : 1;
    if (argc != 4 && argc != 5) return 2;
    for (int i = 0; i < n; i++) {
        int rc = one(4, argv);
        if (rc) return rc;
        fflush(stdout);
    }
    return 0;
}
static int one(int argc, char **argv) {
    if (argc != 4) return 2;
    signal(SIGPIPE, SIG_IGN);
    char mode[32];
    unsigned long long up, down;
    if (sscanf(argv[3], "%31[^:]:%llu:%llu", mode, &up, &down) != 3) return 2;
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(atoi(argv[2]))};
    inet_pton(AF_INET, argv[1], &a.sin_addr);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct timeval tv = {.tv_sec = 15};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    struct timeval ct = {.tv_sec = 6};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &ct, sizeof ct);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) { printf("connect=%s\n", errno == EINPROGRESS ? "timeout" : why(errno)); close(fd); return 0; }
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    char hello[80];
    int hn = snprintf(hello, sizeof hello, "%s\n", argv[3]);
    if (write(fd, hello, hn) != hn) { printf("hello=%s\n", why(errno)); return 0; }

    static unsigned char buf[65536];
    unsigned long long sent = 0, got = 0, bad = 0;
    uint64_t hs = 1469598103934665603ULL, hg = hs;
    const char *rend = NULL, *send_err = NULL;
    int sending = 1;
    int halfclose = !strcmp(mode, "guest-half") || !strcmp(mode, "guest-first");
    if (!strcmp(mode, "guest-reset")) {
        /* send some, then abort: the server must see an error, not an end */
        while (sent < up) {
            size_t n = up - sent < sizeof buf ? up - sent : sizeof buf;
            for (size_t i = 0; i < n; i++) buf[i] = pattern(sent + i, 1);
            ssize_t w = write(fd, buf, n);
            if (w <= 0) break;
            sent += w;
        }
        sleep(1);
        struct linger l = {1, 0};
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
        close(fd);
        printf("aborted sent=%llu\n", sent);
        return 0;
    }
    if (!strcmp(mode, "guest-abort")) {
        /* the server is not reading: write until nothing more is accepted for
         * half a second, so data is certainly still waiting, then abort */
        for (;;) {
            struct pollfd out = {.fd = fd, .events = POLLOUT};
            if (sent >= up || poll(&out, 1, 500) <= 0) break;
            size_t n = up - sent < 8192 ? up - sent : 8192;
            for (size_t i = 0; i < n; i++) buf[i] = pattern(sent + i, 1);
            ssize_t w = send(fd, buf, n, MSG_DONTWAIT);
            if (w <= 0) { if (errno != EAGAIN) break; continue; }
            sent += w;
        }
        struct linger l = {1, 0};
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
        close(fd);
        printf("aborted sent=%llu\n", sent);
        return 0;
    }
    if (!strcmp(mode, "guest-stall")) sleep(3);
    if (!strcmp(mode, "hold")) { sleep(8); halfclose = 1; }
    /* send and receive at once, so neither direction can wait on the other */
    while (!rend || sending) {
        struct pollfd p = {.fd = fd, .events = (rend ? 0 : POLLIN) | (sending ? POLLOUT : 0)};
        if (sending && sent == up) {
            sending = 0;
            if (halfclose) shutdown(fd, SHUT_WR);
            continue;
        }
        if (poll(&p, 1, 15000) <= 0) { if (!rend) rend = "timeout"; break; }
        if (!rend && (p.revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t r = recv(fd, buf, sizeof buf, MSG_DONTWAIT);
            if (r > 0) {
                for (ssize_t i = 0; i < r; i++) bad += buf[i] != pattern(got + i, 2);
                hg = fnv(hg, buf, r);
                got += r;
            } else if (r == 0) rend = "eof";
            else if (errno != EAGAIN) rend = why(errno);
        }
        if (sending && (p.revents & (POLLOUT | POLLERR | POLLHUP))) {
            size_t n = up - sent < 8192 ? up - sent : 8192;
            for (size_t i = 0; i < n; i++) buf[i] = pattern(sent + i, 1);
            ssize_t w = send(fd, buf, n, MSG_DONTWAIT);
            if (w > 0) { hs = fnv(hs, buf, w); sent += w; }
            else if (errno != EAGAIN) { send_err = why(errno); sending = 0; }
        }
    }
    close(fd);
    printf("sent=%llu:%016llx got=%llu:%016llx bad=%llu end=%s%s%s\n", sent, (unsigned long long)hs, got, (unsigned long long)hg, bad,
           rend ? rend : "none", send_err ? " send=" : "", send_err ? send_err : "");
    return 0;
}
