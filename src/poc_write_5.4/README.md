# poc_write_5.4

Minimal 5.4 adaptation of the CVE-2026-99491 write primitive
(`selinux_only.c`, derived from `woshigenm/CVE-2026-99491`, GPL-2.0-only).
It performs the CVE-2026-98499 KASLR leak and the wacom UAF/skb-spray write
to clear the Samsung global `selinux_enforcing` (or another 8-byte target),
without tracefs, cred patching, or KernelSU.

Build for arm64 with `aarch64-linux-android34-clang` (see the Makefile).
The evdev probe timeout in this copy is 9 s with retries to survive boot-time
load. See `../../docs/writeup.md` for details and raw sanitized outputs in
`../../docs/analysis/logs/`.
