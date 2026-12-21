/*
 * SPDX-License-Identifier: GPL-2.0-only
 * Session 15 — functional su daemon/client for the SM-G990U3 5.4 chain.
 * Derived from CVE-2026-99491 research (Copyright (C) 2026 woshigenm,
 * GPL-2.0-only), adapted for Linux 5.4.289-qgki (G990U3UESOIZK2).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define SOCKET_PATH "/data/local/tmp/su.sock"
#define MAX_CMD     (64 * 1024)
#define MAX_OUT     (2 * 1024 * 1024)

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

static int connect_daemon(void)
{
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    if (s < 0) {
        perror("su: socket");
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, SOCKET_PATH, sizeof(addr.sun_path) - 1);
    if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "su: cannot connect to %s: %s\n",
                SOCKET_PATH, strerror(errno));
        close(s);
        return -1;
    }
    return s;
}

static int do_request(int fd, const char *cmd, int *exit_status)
{
    size_t len = strlen(cmd);
    if (len == 0 || len > MAX_CMD) {
        fprintf(stderr, "su: invalid command length\n");
        return -1;
    }
    uint32_t nlen = htonl((uint32_t)len);
    if (write_full(fd, &nlen, sizeof(nlen)) != 0 ||
        write_full(fd, cmd, len) != 0) {
        fprintf(stderr, "su: send failed: %s\n", strerror(errno));
        return -1;
    }

    uint32_t hdr[3];
    if (read_full(fd, hdr, sizeof(hdr)) != 0) {
        fprintf(stderr, "su: no response from daemon\n");
        return -1;
    }
    uint32_t olen = ntohl(hdr[0]);
    uint32_t elen = ntohl(hdr[1]);
    *exit_status = (int32_t)ntohl(hdr[2]);
    if (olen > MAX_OUT || elen > MAX_OUT) {
        fprintf(stderr, "su: response too large\n");
        return -1;
    }
    if (olen > 0) {
        char *out = malloc(olen);
        if (!out) {
            fprintf(stderr, "su: out of memory\n");
            return -1;
        }
        if (read_full(fd, out, olen) != 0) {
            free(out);
            fprintf(stderr, "su: truncated stdout\n");
            return -1;
        }
        fwrite(out, 1, olen, stdout);
        fflush(stdout);
        free(out);
    }
    if (elen > 0) {
        char *err = malloc(elen);
        if (!err) {
            fprintf(stderr, "su: out of memory\n");
            return -1;
        }
        if (read_full(fd, err, elen) != 0) {
            free(err);
            fprintf(stderr, "su: truncated stderr\n");
            return -1;
        }
        fwrite(err, 1, elen, stderr);
        fflush(stderr);
        free(err);
    }
    return 0;
}

static char *join_args(int argc, char **argv, int start)
{
    size_t total = 1;
    for (int i = start; i < argc; i++)
        total += strlen(argv[i]) + 1;
    if (total > MAX_CMD) {
        fprintf(stderr, "su: command too long\n");
        return NULL;
    }
    char *buf = malloc(total);
    if (!buf)
        return NULL;
    buf[0] = '\0';
    for (int i = start; i < argc; i++) {
        if (i > start)
            strcat(buf, " ");
        strcat(buf, argv[i]);
    }
    return buf;
}

int main(int argc, char **argv)
{
    int fd = connect_daemon();
    if (fd < 0)
        return 127;

    if (argc >= 3 && strcmp(argv[1], "-c") == 0) {
        char *cmd = join_args(argc, argv, 2);
        if (!cmd) {
            close(fd);
            return 127;
        }
        int status = 1;
        if (do_request(fd, cmd, &status) != 0)
            status = 127;
        free(cmd);
        close(fd);
        return status;
    }

    if (argc >= 2 && strcmp(argv[1], "--") == 0)
        argc--, argv++;

    if (argc >= 2 && argv[1][0] != '-') {
        char *cmd = join_args(argc, argv, 1);
        if (!cmd) {
            close(fd);
            return 127;
        }
        int status = 1;
        if (do_request(fd, cmd, &status) != 0)
            status = 127;
        free(cmd);
        close(fd);
        return status;
    }

    int status = 0;
    int interactive = isatty(STDIN_FILENO);
    char *line = NULL;
    size_t cap = 0;
    for (;;) {
        if (interactive) {
            fputs("# ", stderr);
            fflush(stderr);
        }
        ssize_t n = getline(&line, &cap, stdin);
        if (n < 0)
            break;
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        if (n == 0)
            continue;
        if (strcmp(line, "exit") == 0 || strcmp(line, "quit") == 0)
            break;
        int is_exec = (strncmp(line, "exec ", 5) == 0 ||
                       strcmp(line, "exec") == 0);
        if (do_request(fd, line, &status) != 0) {
            status = 127;
            break;
        }
        /* Root checkers often drive interactive su with "exec id\n" and
         * expect the process to end as a shell's exec would. */
        if (is_exec)
            break;
    }
    free(line);
    close(fd);
    return status;
}
