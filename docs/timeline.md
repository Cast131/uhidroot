# Timeline of the 13 research sessions

All sessions were conducted on 2026-12-19 on an owned SM-G990U3 running
Android 16 / One UI 8, kernel 5.4.289-qgki, build `G990U3UESOIZK2`. The
work was done in a private lab repository; the public repository contains
sanitized sources, analysis notes, selected raw logs, and UI screenshots.

| Session | Focus | Outcome |
|---:|---|---|
| 1 | Environment and reconnaissance | Tool inventory, ADB surface, SELinux/config checks, shallow clones of community repos, firmware search |
| 2 | Kernel extraction and symbols | Extracted `kernel.elf` from `boot.img.lz4`, rebuilt kallsyms, installed `vmlinux-to-elf`, `lz4`, NDK r30 |
| 3 | Wacom/HID analysis | Base validation, identified inlined Wacom paths and `uhid_device_add_worker` symbols; no separate `hid_wacom` module in vendor ramdisk |
| 4 | CVE-2026-98499 5.4 leak | Ported the wacom OOB read; found 5.4 `uhid_device` offsets (indices 1096/1097, 2284/2285) and the CFI-thunk slide calculation |
| 5 | CVE-2026-99491 5.4 write | Ported the UAF/skb-spray/input_dev write; identified 5.4 `input_dev` offsets and Samsung's global `selinux_enforcing`; first Permissive switch |
| 6-bis | Tracefs oracle + first KDP attempt | Repaired tracefs `rss_stat` trigger; discovered KDP converts creds to read-only EL2-protected objects; double-lease identity patch caused a reboot and was not retried |
| 7 | KDP bypass analysis | Rejected usermode-helper forging; proved capability-only `bprm->cred` patch (`CapEff=0x0005000e0005000e`) avoids EL2 identity panic; KernelSU lacks 5.4 build; planned minimal KDP module |
| 8 | Minimal KDP module | Acquired Samsung 5.4.289 source + OIZK2 delta; built module on macOS with NDK clang 21; reconstructed MODVERSIONS CRCs from `kernel.elf`; verified CFI type IDs; `mod_kdp_root` produced `uid=0` with full caps using `prepare_ro_creds` + `kdp_assign_pgd` + DEFEX sync |
| 9 | Root shell + Enforcing trial | Ephemeral root shell works under Permissive; Enforcing kills stdio/operations because root cred SID is `u:r:kernel:s0` while inherited fds are `u:r:shell:s0`; reverted to Permissive |
| 10 | Enforcing with fresh fds/PTY | New fds opened after cred change allow I/O, `/proc`, `/sysfs`, builtins, and PTY traffic under Enforcing, but exec of system binaries fails (rc 127), `/data/local/tmp` creation gets `EACCES`, and `echo 0 > enforce` gets `EACCES`; kworker/usermode-helper route not viable |
| 11 | Boot-time auto-trigger | Shizuku-Next starts at boot over wireless debugging (no Samsung FOTA agent on device); custom `BootRoot` app starts via `BOOT_COMPLETED` → foreground service → Shizuku shell → `auto_root_cmd.sh`; first successful auto-root in ~54 s; fixed evdev timeouts, broadcast lifetime, and Android 16 incremental-install system_server crashes |
| 12 | Auto-root polish and rollback | Added BootRoot toggle (`auto_root_enabled`), status/log UI, Run now, and idempotent `uninstall_all.sh`; verified toggle OFF+reboot skip, Run now, toggle ON+reboot; full destructive uninstall left pending owner confirmation |
| 13 | Material 3 Expressive UI | Migrated BootRoot to Gradle 8.14/AGP 8.11.1 with Material 1.14.0, `Theme.Material3Expressive.DynamicColors`, loading indicator, Snackbars, spring motion, log dialog with Copy, and dynamic color; verified tests again and captured UI screenshots |

## Key milestones in detail

### Session 4 — Leak port

The first 6.12-based PoC expected `uhid + 88 + 4*idx` and a 2 MB-aligned
slide. On 5.4 the `uhid_device` layout moved (`input2.data` at `uhid+0x46`,
`input_buf` at `uhid+0x40`), so the same calculation is `uhid + 72 + 4*idx`.
`waitq.head.next` is at `uhid+0x1168`; `worker.func` is at `uhid+0x23f8`.
The actual value stored in `worker.func` is the CFI thunk
`uhid_device_add_worker.cfi_jt`; computing the slide against the thunk
makes it 4 KB-aligned rather than 2 MB-aligned. First leak:
`worker.func = 0xffffffc01181bc94`, `slide = 0x58000`.

### Session 5 — Write port

The 99491 UAF write was ported with 5.4 `input_dev` offsets:
`num_vals=1512`, `max_vals=1516`, `vals=1520` (8 bytes lower than the 5.15
reference). The initial target `selinux_state+1` did not affect
`getenforce`; disassembly showed the Samsung build consults the global
`selinux_enforcing` at `0xffffffc013449414 + slide`. A write to that
address changed `getenforce` from `Enforcing` to `Permissive` without a
panic.

### Session 6-bis — KDP discovery and the panic boundary

Tracefs showed `prepare_creds` allocations, but writing `+0x10` of the
candidate did not change `geteuid()`. Disassembly revealed that
`commit_creds`, `copy_creds`, and `override_creds` route through
`prepare_ro_creds` when KDP is enabled and install a read-only credential.
An attempt to patch uid/euid via a double-lease `execve` ended in a full
device reboot; consistent with the S24U research, the EL2 identity check
rejects uid>1000 → 0 transitions. The experiment was stopped and not
retried.

### Session 7 — Capability-only pivot

Keeping uid/gid/euid/egid at 2000 and patching only capability words in
`bprm->cred` (three overlapping fixed words at `+0x36/+0x3a/+0x3e`) gave
`CapEff=0x0005000e0005000e`, `CapBnd=0x0e`, including `CAP_SYS_MODULE`.
The stall used `ptrace(PTRACE_O_TRACEEXIT)` in `de_thread()` rather than
leases. The child survived KDP/EL2 with no panic.

### Session 8 — Minimal KDP module

Samsung's full 5.4.289 source plus the OIZK2 delta was compiled on macOS
with NDK clang 21. `Module.symvers` CRCs were reconstructed from
`kernel.elf` `__kcrctab`, and the CFI type IDs for `FivE` and
`work_func_t` matched the device kernel. `mod_test` loaded only after
SELinux was Permissive. `mod_kdp_root` ran `prepare_creds` in a root
kworker, called `prepare_ro_creds(rw, 0, target)`, installed the RO cred
at `task+0x800/0x808`, called `kdp_assign_pgd(target)`, and synchronized
DEFEX with `get_task_creds`/`set_task_creds(target, 1,1,1, flags)`. The
child reached `uid=0` with all capabilities and exited cleanly.

### Sessions 9–10 — Enforcing limits

Under Enforcing, the root credential's SELinux SID is `u:r:kernel:s0`
while the inherited descriptors were opened by `u:r:shell:s0`; FD use is
denied and the shell exits. Fresh descriptors opened after the cred
change, `/proc` and `/sysfs` reads, builtins, and PTY I/O work under
Enforcing, but `exec` of `/system/bin` binaries fails with rc 127,
creating files under `/data/local/tmp` gets `EACCES`, and writing
`/sys/fs/selinux/enforce` gets `EACCES`. A kworker/usermode-helper shell
would have the same SID and is blocked further by
`CONFIG_STATIC_USERMODEHELPER` pointing at a missing helper path.

### Session 11 — Boot auto-trigger

The device lacks `com.sdet.fotaagent`, so Shizuku-Next cannot use the
Samsung system-UID path. Shizuku-Next's wireless-debugging start-on-boot
path works with a saved authorization and watchdog. `BootRoot` receives
`BOOT_COMPLETED`, starts a `specialUse` foreground service to survive the
broadcast timeout, waits for Shizuku, and runs
`/data/local/tmp/auto_root_cmd.sh`. The first full boot ended in `uid=0`,
`Permissive`, and `AUTO_ROOT_DONE` about 54 seconds after boot. Two
important device-specific findings were recorded: incremental APK install
crashed `system_server` (use `--no-incremental`), and boot-time evdev
probes needed a longer 9-second timeout with retries.

### Session 12 — Toggle, log, and uninstall

BootRoot gained a persistent `auto_root_enabled` SharedPreferences switch,
status/result display, Run now, View log, and Uninstall everything.
Tests passed: OFF + reboot skipped the chain (Enforcing, no module, no
log); Run now from a clean state produced uid=0 with a loading indicator;
ON + reboot re-ran the auto-root. `scripts/uninstall_all.sh` is idempotent
and syntax-checked, but the full destructive uninstall was left for an
explicit owner decision.

### Session 13 — Material 3 Expressive

The manual aapt2/javac build was replaced by a Gradle 8.14 / AGP 8.11.1
project using Material Components 1.14.0, AppCompat 1.7.1, and core 1.16.0.
The UI uses `Theme.Material3Expressive.DynamicColors.DayNight.NoActionBar`,
a centered MaterialToolbar, status card, MaterialSwitch, pill buttons,
M3 Expressive LoadingIndicator, Snackbars, a scrollable log dialog with
Copy, and spring animations. Tests repeated successfully, including a final
auto-root reboot (about 52 s) and dynamic color change from blue/lavender
to orange/gold after refreshing Samsung's color palette and recreating the
Activity. A README, disclaimer, sanitized analysis, and public write-up
preparation followed in Session 14.
