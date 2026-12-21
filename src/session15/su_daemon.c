/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Session 15 — functional su daemon/client for the SM-G990U3 5.4 chain.
 * Derived from CVE-2026-99491 research (Copyright (C) 2026 woshigenm,
 * GPL-2.0-only), adapted for Linux 5.4.289-qgki (G990U3UESOIZK2).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SOCKET_PATH "/data/local/tmp/su.sock"
#define LOG_PATH    "/data/local/tmp/su.log"
#define PID_PATH    "/data/local/tmp/su_daemon.pid"
#define MAX_CMD     (64 * 1024)
#define MAX_OUT     (1024 * 1024)

static void log_msg(const char *fmt, ...)
{
    char buf[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    int fd = open(LOG_PATH, O_WRONLY | O_CREAT | O_APPEND, 0644);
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

static int read_full(int fd, void *buf, size_t len)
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

static int write_full(int fd, const void *buf, size_t len)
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

static int run_command(const char *cmd, char **out, size_t *outlen,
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
    char *obuf = malloc(MAX_OUT + 1);
    char *ebuf = malloc(MAX_OUT + 1);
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
                if (olen < MAX_OUT) {
                    size_t take = (size_t)n;
                    if (olen + take > MAX_OUT)
                        take = MAX_OUT - olen;
                    memcpy(obuf + olen, tmp, take);
                    olen += take;
                }
            } else {
                if (elen < MAX_OUT) {
                    size_t take = (size_t)n;
                    if (elen + take > MAX_OUT)
                        take = MAX_OUT - elen;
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

static void handle_client(int fd)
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
        if (read_full(fd, &nlen, sizeof(nlen)) != 0)
            break;
        uint32_t n = ntohl(nlen);
        if (n == 0 || n > MAX_CMD) {
            log_msg("peer uid=%d pid=%d invalid cmd len=%u\n",
                    (int)cred.uid, (int)cred.pid, n);
            break;
        }
        char *cmd = malloc((size_t)n + 1);
        if (!cmd)
            break;
        if (read_full(fd, cmd, n) != 0) {
            free(cmd);
            break;
        }
        cmd[n] = '\0';
        log_msg("peer uid=%d pid=%d cmd=%s\n",
                (int)cred.uid, (int)cred.pid, cmd);

        char *out = NULL, *err = NULL;
        size_t outlen = 0, errlen = 0;
        int status = run_command(cmd, &out, &outlen, &err, &errlen);
        uint32_t hdr[3] = {
            htonl((uint32_t)outlen),
            htonl((uint32_t)errlen),
            (uint32_t)htonl((uint32_t)status)
        };
        if (write_full(fd, hdr, sizeof(hdr)) != 0 ||
            (outlen && write_full(fd, out, outlen) != 0) ||
            (errlen && write_full(fd, err, errlen) != 0)) {
            free(out); free(err); free(cmd);
            break;
        }
        free(out);
        free(err);
        free(cmd);
    }
}

static void daemonize(void)
{
    pid_t pid = fork();
    if (pid < 0)
        _exit(1);
    if (pid > 0)
        _exit(0);
    setsid();
    pid = fork();
    if (pid < 0)
        _exit(1);
    if (pid > 0)
        _exit(0);
    chdir("/");
    umask(0);
    int fd = open("/dev/null", O_RDWR);
    if (fd >= 0) {
        dup2(fd, STDIN_FILENO);
        dup2(fd, STDOUT_FILENO);
        dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO)
            close(fd);
    }
}

int main(void)
{
    signal(SIGPIPE, SIG_IGN);
    signal(SIGCHLD, SIG_IGN);

    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) {
        log_msg("socket failed: %s\n", strerror(errno));
        return 1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);

    unlink(SOCKET_PATH);
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        log_msg("bind failed: %s\n", strerror(errno));
        close(s);
        return 1;
    }
    chmod(SOCKET_PATH, 0666);
    if (listen(s, 16) != 0) {
        log_msg("listen failed: %s\n", strerror(errno));
        close(s);
        return 1;
    }

    daemonize();

    int pfd = open(PID_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (pfd >= 0) {
        dprintf(pfd, "%d\n", (int)getpid());
        close(pfd);
    }
    log_msg("daemon started pid=%d uid=%d euid=%d\n",
            (int)getpid(), (int)getuid(), (int)geteuid());

    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) {
            if (errno == EINTR)
                continue;
            log_msg("accept failed: %s\n", strerror(errno));
            sleep(1);
            continue;
        }
        pid_t pid = fork();
        if (pid == 0) {
            close(s);
            handle_client(c);
            close(c);
            _exit(0);
        }
        close(c);
    }
}
