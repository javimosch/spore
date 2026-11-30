/* A test tool that runs ONLY inside the guest (busybox has no UDP). */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SUP "10.77.0.1"

static struct sockaddr_in at(const char *ip, int port) {
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}
static int readable(int fd, int ms) {
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, ms) > 0;
}
static long ms_now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void fill(unsigned char *b, int n, int seq) {
    for (int i = 0; i < n; i++) b[i] = (unsigned char)(seq * 31 + i * 7 + 3);
}
/* sizes from 1 to 1472, both ends included */
static int size_of(int i) { return i == 0 ? 1 : i == 1 ? 1472 : 1 + (i * 263) % 1472; }

static int udp_echo(int n) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0), ok = 0, bad = 0, lost = 0;
    struct sockaddr_in to = at(SUP, 7);
    if (connect(fd, (struct sockaddr *)&to, sizeof to)) { perror("connect"); return 1; }
    for (int i = 0; i < n; i++) {
        unsigned char out[1500], in[2000];
        int len = size_of(i);
        fill(out, len, i);
        if (send(fd, out, len, 0) != len || !readable(fd, 1000)) { lost++; continue; }
        int got = recv(fd, in, sizeof in, 0);
        if (got == len && !memcmp(in, out, len)) ok++; else bad++;
    }
    printf("echo ok=%d bad=%d lost=%d\n", ok, bad, lost);
    return 0;
}
/* every datagram starts with its number, so any echo can be checked alone */
static int udp_burst(int n) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0), received = 0, bad = 0, sent = 0;
    int room = 4 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    struct sockaddr_in to = at(SUP, 7);
    connect(fd, (struct sockaddr *)&to, sizeof to);
    static unsigned char seen[100000];
    unsigned char out[1500], in[2000], want[1500];
    for (int i = 0; i <= n; i++) {
        if (i < n) {
            int len = 4 + (i * 131) % 1400;
            memcpy(out, &i, 4);
            fill(out + 4, len - 4, i);
            if (send(fd, out, len, 0) == len) sent++;
        }
        long end = ms_now() + (i == n ? 1000 : 0);
        while (readable(fd, i == n ? 200 : 0)) {
            int got = recv(fd, in, sizeof in, 0), seq = -1;
            if (got >= 4) memcpy(&seq, in, 4);
            if (seq < 0 || seq >= n || got != 4 + (seq * 131) % 1400 || seen[seq]) { bad++; continue; }
            fill(want, got - 4, seq);
            if (memcmp(in + 4, want, got - 4)) bad++; else { received++; seen[seq] = 1; }
            if (i == n && ms_now() > end) break;
        }
    }
    printf("burst sent=%d received=%d bad=%d\n", sent, received, bad);
    return 0;
}
static unsigned short sum16(const void *p, int n) {
    const unsigned char *b = p;
    unsigned long s = 0;
    for (int i = 0; i + 1 < n; i += 2) s += (b[i] << 8) | b[i + 1];
    if (n & 1) s += b[n - 1] << 8;
    while (s >> 16) s = (s & 0xffff) + (s >> 16);
    return htons((unsigned short)~s);
}
static int icmp_ping(int count, int size) {
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP), ok = 0, bad = 0, lost = 0;
    struct sockaddr_in to = at(SUP, 0);
    for (int i = 0; i < count; i++) {
        unsigned char out[1600] = {0}, in[2000];
        struct icmphdr *h = (struct icmphdr *)out;
        h->type = ICMP_ECHO;
        h->un.echo.id = htons(4242);
        h->un.echo.sequence = htons(i);
        fill(out + 8, size, i);
        h->checksum = sum16(out, 8 + size);
        sendto(fd, out, 8 + size, 0, (struct sockaddr *)&to, sizeof to);
        long end = ms_now() + 1000;
        int done = 0;
        while (!done && ms_now() < end && readable(fd, 100)) {
            int got = recv(fd, in, sizeof in, 0), hl = (in[0] & 15) * 4;
            struct icmphdr *r = (struct icmphdr *)(in + hl);
            if (got < hl + 8 || r->type != ICMP_ECHOREPLY || ntohs(r->un.echo.id) != 4242 || ntohs(r->un.echo.sequence) != i) continue;
            done = 1;
            if (got - hl == 8 + size && !memcmp(in + hl + 8, out + 8, size) && sum16(in + hl, got - hl) == 0) ok++; else bad++;
        }
        if (!done) lost++;
    }
    printf("ping size=%d ok=%d bad=%d lost=%d\n", size, ok, bad, lost);
    return 0;
}
static int closed_port(int port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = at(SUP, port);
    connect(fd, (struct sockaddr *)&to, sizeof to);
    send(fd, "x", 1, 0);
    char b[8];
    if (!readable(fd, 2000)) { puts("silent"); return 0; }
    if (recv(fd, b, sizeof b, 0) < 0 && errno == ECONNREFUSED) puts("refused"); else puts("answered");
    return 0;
}
/* what happens to a TCP connection attempt, within 700 ms */
static int tcp_try(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    struct sockaddr_in to = at(ip, port);
    int r = connect(fd, (struct sockaddr *)&to, sizeof to), err = r ? errno : 0;
    if (r && err == EINPROGRESS) {
        struct pollfd p = {fd, POLLOUT, 0};
        if (poll(&p, 1, 700) <= 0) { puts("timeout"); return 0; }
        socklen_t n = sizeof err;
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &n);
    }
    puts(err == 0 ? "connected" : err == ECONNREFUSED ? "refused" : "unreachable");
    return 0;
}
static int udp_send(const char *ip, int port, const char *text) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in to = at(ip, port);
    int ok = 0;
    for (int i = 0; i < 3; i++)
        ok += sendto(fd, text, strlen(text), 0, (struct sockaddr *)&to, sizeof to) == (ssize_t)strlen(text);
    printf("sent=%d\n", ok);
    usleep(100000);
    return 0;
}
int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "echo")) return udp_echo(atoi(argv[2]));
    if (argc == 3 && !strcmp(argv[1], "burst")) return udp_burst(atoi(argv[2]));
    if (argc == 4 && !strcmp(argv[1], "ping")) return icmp_ping(atoi(argv[2]), atoi(argv[3]));
    if (argc == 3 && !strcmp(argv[1], "closed")) return closed_port(atoi(argv[2]));
    if (argc == 4 && !strcmp(argv[1], "tcp")) return tcp_try(argv[2], atoi(argv[3]));
    if (argc == 5 && !strcmp(argv[1], "udpsend")) return udp_send(argv[2], atoi(argv[3]), argv[4]);
    fprintf(stderr, "usage: netprobe echo|burst N | ping N SIZE | closed PORT | tcp IP PORT | udpsend IP PORT TEXT\n");
    return 2;
}
