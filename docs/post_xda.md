# XDA post draft

## [Research] Ephemeral in-memory root on Galaxy S21 FE 5G (SM-G990U3) — One UI 8 / Android 16 / kernel 5.4

### TL;DR

- Ported two public Wacom HID vulnerabilities — CVE-2026-98499 (OOB read)
  and CVE-2026-99491 (UAF write) — to the SM-G990U3's Linux 5.4.289-qgki
  kernel.
- Used a capability-only `bprm->cred` patch to survive Samsung KDP/EL2,
  then a minimal external module (`prepare_ro_creds` + `kdp_assign_pgd` +
  DEFEX sync) to obtain a real `uid=0` process with full capabilities.
- Boot-time automation: Shizuku-Next starts via wireless debugging and a
  small `BootRoot` app triggers the chain from `BOOT_COMPLETED`, producing
  a fresh in-memory root about 50–65 seconds after boot.
- The bootloader stays locked, Knox reads `0x0`, and `/system`/partitions
  are not modified. **This is not a persistent root or a `su` manager.**
  SELinux must be Permissive, and the root credential has the
  `u:r:kernel:s0` domain, so Enforcing blocks execution of system binaries
  and `/data/local/tmp` access. Read the limitations before flashing
  anything or getting excited.

### Background

The SM-G990U3 on the `G990U3UESOIZK2` build (reported patch level
2026-11-05) runs Android 16 / One UI 8 on kernel 5.4.289-qgki. The
bootloader is locked and the Samsung FOTA agent (`com.sdet.fotaagent`) is
not shipped on this model. Most modern Samsung root work targets 5.10+ or
6.x kernels, and KernelSU does not have a 5.4 build for this device.

The starting point here was two public Wacom HID bugs reachable from the
`shell` user through `/dev/uhid`: a read-only OOB leak (CVE-2026-98499)
and a sibling-`input_dev` use-after-free that yields a constrained 8-byte
write (CVE-2026-99491). Both are public in NVD with upstream kernel fixes,
and the upstream author published PoCs for 6.12/5.15. This project ports
them to 5.4 and bridges the last gap: Samsung's EL2 KDP credential
protection.

### Chain summary

1. **KASLR/heap leak (`poc_leak_5.4`)**: Wacom OOB read; 5.4 offsets are
   `uhid + 72 + 4*idx`, with indices 2284/2285 leaking the CFI thunk of
   `uhid_device_add_worker` (`0xffffffc0117c3c94` at link time). Slide is
   computed against the thunk and is 4 KB aligned.
2. **8-byte write (`poc_write_5.4`)**: Wacom UAF + skb reclaim + fake
   `input_dev`; the pad's MUTE report writes either the switch word
   `05 00 0e 00 00 00 00 00` or eight zero bytes via SYN. On this Samsung
   build the useful target is the global `selinux_enforcing`
   (`0xffffffc013449414 + slide`), not `selinux_state+1`. This turns
   SELinux Permissive.
3. **Capability-only pivot (`poc_capmod`)**: stalls `execve` in
   `de_thread()` with `ptrace`, patches only capability words in
   `bprm->cred` (uid/euid stay 2000), yielding
   `CapEff=0x0005000e0005000e` and `CAP_SYS_MODULE`. Identity-changing
   cred patches are rejected by KDP's EL2 `uid_checking` and can panic the
   device.
4. **Minimal KDP module (`mod_kdp_root`)**: loaded via `finit_module` in
   the permissive window. A root kworker calls
   `prepare_creds()` → `prepare_ro_creds(rw, 0, target)` → installs the RO
   cred at `task+0x800/0x808` → `kdp_assign_pgd(target)` → DEFEX sync via
   `get_task_creds`/`set_task_creds(target, 1,1,1, flags)`. Result:
   `uid=0`, full 5.4 capabilities, no panic.
5. **Boot automation**: Shizuku-Next (`moe.shizuku.privileged.api`,
   v14.0.46-next) with wireless-debugging start-on-boot, saved
   authorization, and watchdog. `BootRoot` (`dev.local.bootroot`) receives
   `BOOT_COMPLETED`, starts a `specialUse` foreground service, waits for
   the Shizuku binder, and runs `/data/local/tmp/auto_root_cmd.sh` via
   `Shizuku.newProcess`. The script waits for boot load to settle, flips
   SELinux with retries, and loads the module.

Build notes: the 5.4 module was compiled on macOS with NDK clang 21
against Samsung's 5.4.289 source tree + OIZK2 delta, with exact vermagic
`5.4.289-qgki-32192773-abG990U3UESOIZK2 SMP preempt mod_unload modversions
aarch64`, MODVERSIONS CRCs reconstructed from `kernel.elf` `__kcrctab`,
CFI type IDs verified against the device kernel, global stack-protector
mode matched, and no-sanitize wrappers for KDP functions without CFI
thunks.

### Status table

| Item | Result |
|---|---|
| Device | SM-G990U3 (Galaxy S21 FE 5G, `r9q`) |
| OS / kernel | Android 16 / One UI 8; 5.4.289-qgki-32192773-abG990U3UESOIZK2 |
| Build / patch | `G990U3UESOIZK2`, reported patch 2026-11-05 |
| Root | Ephemeral `uid=0` process, full 5.4 capabilities |
| Auto-root | Yes — ~52–63 s after boot in measured runs |
| Bootloader | Locked |
| Knox warranty bit | `0x0` (unchanged) |
| `/system` / partitions | Not modified |
| SELinux | Permissive after run (required for module load) |
| Persistent `su` | No |
| Uninstall | `scripts/uninstall_all.sh` (idempotent; full destructive run left as an owner decision) |

### Screenshots

The BootRoot manager is a Material 3 Expressive app (Gradle 8.14, Material
Components 1.14.0, dark dynamic color):

| | |
|---|---|
| ![BootRoot main UI](images/s13_ui_main.png) | ![Run now in progress](images/s13_ui_running.png) |
| ![Log dialog](images/s13_ui_log_dialog.png) | ![Dynamic color palette after change](images/s13_ui_final_palette.png) |

### Repository

`https://github.com/Cast131/uhidroot`

Contents include:

- `docs/writeup.md` — full technical paper with offsets, mitigations,
  build steps, and limits.
- `docs/timeline.md` — the 13 research sessions in brief.
- `docs/analysis/` — sanitized notes and selected sanitized raw logs.
- `src/poc_leak_5.4`, `src/poc_write_5.4`, `src/poc_capmod`,
  `src/mod_kdp_root`, `src/bootroot`.
- `scripts/uninstall_all.sh` and `scripts/sanitize_check.sh`.
- `docs/responsible_disclosure.md` — CVE status, fix commits, and
  disclosure assessment.

No firmware, `kernel.elf`, Samsung source, APK, keystore, `.ko`, or
unsanitized logs are redistributed.

### Limitations (important)

- **No Enforcing root shell.** The KDP credential has domain
  `u:r:kernel:s0`. Under Enforcing, inherited fds from `u:r:shell:s0` are
  denied, executing `/system/bin` binaries fails (rc 127), creating files
  in `/data/local/tmp` returns EACCES, and reverting `enforce` from inside
  the root shell gets EACCES. The chain leaves the device Permissive. A
  proper SELinux `su`/`ksu` domain is future work, not part of this
  release.
- **Specific build.** Offsets, CRCs, CFI IDs, vermagic, and KDP addresses
  are tied to SM-G990U3 `G990U3UESOIZK2`. Other builds need re-derivation
  from their own firmware/kernel image.
- **Public CVE dependency.** Both CVEs are public and fixed upstream; this
  build lacks the fixes. A Samsung update with the Wacom patches will break
  the chain.
- **Probability.** The 99491 reclaim can miss; a bad reclaim can panic.
  Boot-time retries and 9-second evdev timeouts reduce the failure rate.
- **No persistence.** Kernel modules live in memory and disappear on
  reboot; the boot app re-runs the chain.
- **Uninstall script** was syntax-checked and reviewed but not tested as a
  full destructive run on the final build.

### Credits

- woshigenm for the public CVE-2026-98499 and CVE-2026-99491 research and
  upstream PoCs.
- KernelSU and Root-My-Galaxy-Payloads for the Samsung KDP/RKP/DEFEX
  pattern; S24U-99491-RootTimer for the capability-only insight;
  ghostlock-a17 for the usermode-helper analysis; RikkaApps and
  rushiranpise for Shizuku/Shizuku-Next.

### Disclaimer

This is research for **your own device** only. Running kernel exploits and
loading modules can brick your phone, void warranties, reduce security, or
trigger Knox/warranty flags; the authors take no responsibility. It is not
affiliated with Samsung, Google, or any upstream project. Read the full
[DISCLAIMER.md](../DISCLAIMER.md) and verify local laws before use.
