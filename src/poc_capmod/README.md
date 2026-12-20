# poc_capmod

Capability-only 5.4 payload (`caponly.c`, derived from
`woshigenm/CVE-2026-99491`, GPL-2.0-only). It stalls an `execve` with
`ptrace(PTRACE_O_TRACEEXIT)` in `de_thread()`, leaks the `bprm->cred`
allocation via tracefs, and uses the wacom UAF write primitive to patch only
the capability words in `bprm->cred` (`CapEff=0x0005000e0005000e`,
`CapBnd=0x0e`) while leaving uid/euid at 2000. Because the identity does not
change, Samsung KDP/EL2 accepts the resulting read-only credential.

It can then call `finit_module` (after a temporary permissive window) to load
`mod_kdp_root.ko` with the runtime addresses, and optionally run a root shell
command. Requires `/dev/uhid`, tracefs `rss_stat/trigger` access (shell
`readtracefs`), and the matching 5.4 offsets.
