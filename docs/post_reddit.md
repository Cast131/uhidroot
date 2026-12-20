# Reddit post draft

**Title:** Ephemeral in-memory root on a locked Galaxy S21 FE (SM-G990U3,
Android 16, kernel 5.4) — two public Wacom CVEs, a minimal KDP module, and
auto-root on every boot

**TL;DR (3–4 lines):**

- I ported CVE-2026-98499 (Wacom OOB read) and CVE-2026-99491 (Wacom UAF
  write) to the SM-G990U3's Linux 5.4.289-qgki kernel.
- A capability-only `bprm->cred` patch gets `CAP_SYS_MODULE` past Samsung
  KDP; a small external module then uses `prepare_ro_creds` +
  `kdp_assign_pgd` + DEFEX sync to install a real `uid=0` KDP credential.
- A small app + Shizuku-Next re-runs the chain on every boot (~50–65 s),
  with the bootloader still locked, Knox at `0x0`, and no `/system`
  changes.
- Important limits: SELinux must be Permissive, the root process has
  `u:r:kernel:s0` (so Enforcing blocks exec/data paths), and there is no
  persistent `su` daemon. It's an ephemeral in-memory root that
  auto-restores, not classic persistent root.

**What actually works:**

- KASLR/heap leak from the shell domain (5.4 offsets: `uhid + 72 + 4*idx`;
  indices 2284/2285 leak the CFI thunk for `uhid_device_add_worker`).
- 8-byte write via the wacom UAF + skb reclaim + fake `input_dev`; on this
  Samsung 5.4 build the useful target is the global `selinux_enforcing`
  (`0xffffffc013449414 + slide`), not `selinux_state+1`.
- Capability-only credential patch: keep uid/euid at 2000, set
  `CapEff=0x0005000e0005000e` / `CapBnd=0x0e`, survive KDP/EL2. Changing
  uid/euid instead is rejected by EL2's identity check and can cause a
  watchdog reset/panic (I hit that once and did not retry).
- Minimal 5.4 module (`mod_kdp_root`) built on macOS with NDK clang 21
  against Samsung's 5.4.289 source + OIZK2 delta, exact vermagic,
  MODVERSIONS CRCs reconstructed from `kernel.elf`, and CFI-compatible
  no-sanitize wrappers.
- BootRoot app: `BOOT_COMPLETED` → `specialUse` foreground service →
  `Shizuku.newProcess` → `auto_root_cmd.sh`; Shizuku-Next starts at boot
  through wireless debugging (the Samsung FOTA agent isn't present on this
  model). UI is Material 3 Expressive with a toggle, Run now, View log,
  and uninstall script.

**What does NOT work / limitations (please read before asking):**

- No Enforcing root shell: the KDP cred is `u:r:kernel:s0`; inherited fds
  from `u:r:shell:s0` are denied, exec of `/system/bin` fails (rc 127), and
  creating files in `/data/local/tmp` returns EACCES under Enforcing.
  Reverting `enforce` from inside the root shell also fails. The chain
  leaves SELinux Permissive.
- No KernelSU-style manager, no persistent `su`; module is memory-only and
  reloaded at each boot.
- Specific to SM-G990U3 `G990U3UESOIZK2` / kernel 5.4.289-qgki. Offsets,
  CRCs, CFI IDs, KDP addresses, and vermagic are build-specific.
- Depends on public CVEs; a future Samsung update with the Wacom fixes
  breaks it. 8-byte reclaim is probabilistic; retries help but a bad
  reclaim can still panic.
- The full uninstall script (`scripts/uninstall_all.sh`) is syntax-checked
  and documented but the final destructive run was left for an owner
  decision; don't treat it as battle-tested.

**Screenshots:**

- Before dynamic color (Material 3 Expressive, blue/lavender):
  `images/s13_ui_main.png`
- Run now in progress with expressive loading indicator + snackbar:
  `images/s13_ui_running.png`
- Log dialog with uid=0 / AUTO_ROOT_DONE: `images/s13_ui_log_dialog.png`
- Final UI after Samsung color palette change (orange/gold):
  `images/s13_ui_final_palette.png`

**Repo:** `https://github.com/Cast131/uhidroot`

The repo has the full write-up (`docs/writeup.md`), sanitized notes and
logs, the source for the leak/write/capmod/module/BootRoot app, and
`docs/responsible_disclosure.md`. Both CVEs are already public with NVD
entries and kernel fix commits; no undisclosed 0-day is included.

**Discussion points:**

1. Practical path to an Enforcing root domain (`u:r:ksu:s0` or a minimal
   policy) on 5.4 KDP — is a small task-scoped module + SELinux policy
   enough, or does this need a KernelSU-style integration?
2. Better allocator grooming for the wacom UAF to cut the panic risk
   during boot load.
3. Portable reconstruction of 5.4 MODVERSIONS CRCs/CFI IDs from vendor
   `kernel.elf` for other Samsung 5.4 builds.
4. Whether Samsung considers the KDP module-load sequence a hardening gap
   worth addressing independent of the public HID CVEs.

**Disclaimer:** For your own device and authorized research only. Kernel
exploitation and module loading can brick devices, void warranties, or
leave them less secure. Not affiliated with Samsung or the upstream
authors. See [DISCLAIMER.md](../DISCLAIMER.md).
