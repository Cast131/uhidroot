# uhidroot — Samsung SM-G990U3 (Linux 5.4) root chain

Research artifacts for an in-memory root chain on the Samsung SM-G990U3
running Android 16 / One UI 8 and kernel 5.4.289-qgki. The chain combines
the public Wacom HID bugs CVE-2026-98499 and CVE-2026-99491 with a minimal
Samsung KDP-aware module, and re-applies itself at boot through
Shizuku-Next and a small Android app called BootRoot.

**Repository:** <https://github.com/Cast131/uhidroot>

> **TL;DR:** Ephemeral in-memory root on SM-G990U3 with One UI 8 and a
> locked bootloader, with Knox warranty bit remaining `0x0`; the root
> process is re-established automatically on every boot. It is **not** a
> classic persistent root and it requires SELinux Permissive after the run.

## Status

| Item | Value |
|---|---|
| Device | Samsung SM-G990U3 (Galaxy S21 FE 5G, `r9q`) |
| OS | Android 16 / One UI 8 |
| Kernel | `5.4.289-qgki-32192773-abG990U3UESOIZK2` |
| Build | `G990U3UESOIZK2` |
| Security patch level | 2026-11-05 |
| Result | Ephemeral `uid=0` process with full 5.4 capabilities; automatic boot-time re-application (~50–65 s) |
| Bootloader | Locked; no unlock used |
| Knox warranty bit | `0x0` (unchanged) |
| SELinux | Enforcing before run; Permissive after the chain (required for module load) |
| `/system` / partitions | Not modified |
| Tested on | One owned SM-G990U3 unit; not a universal exploit |

## Requirements

- An owned SM-G990U3 on the matching `G990U3UESOIZK2` / kernel 5.4.289-qgki
  build. Do not run this on a device you do not own.
- The device firmware for your own copy of `kernel.elf`/kallsyms extraction
  (firmware and `kernel.elf` are **not** included).
- Android NDK r30 (clang 21) or a compatible aarch64 Android clang wrapper;
  LLVM `ld.lld`/`llvm-objcopy`/`llvm-objdump`/`llvm-nm`/`llvm-readelf` and
  Python 3 for the leak/write PoCs.
- Samsung's Linux 5.4.289 source tree plus the OIZK2 delta for building
  `mod_kdp_root.ko` (the source tree is not redistributed here).
- JDK 17, Android SDK platform 36, and build-tools 36.0.0 for the BootRoot
  Gradle project (Gradle 8.14 wrapper included).
- `adb`, and Shizuku-Next (`moe.shizuku.privileged.api`, v14.0.46-next
  tested) for the boot-time shell context.
- A way to run the PoCs as the `shell` user with access to `/dev/uhid` and
  the tracefs `rss_stat` trigger (the standard shell uid 2000 groups on this
  device provide both).

## How to reproduce (short version)

See [docs/writeup.md](docs/writeup.md) for the full technical paper and
offset tables. The condensed sequence is:

1. Extract `kernel.elf` and the symbols from your own firmware copy; verify
   the link-time addresses for your build.
2. Build `src/poc_leak_5.4` (`poc.c`) and confirm the leak of
   `uhid_device` and the CFI-thunk KASLR slide from the shell domain.
3. Build `src/poc_write_5.4` (`selinux_only.c`) and verify that writing the
   Samsung global `selinux_enforcing` changes `getenforce` to Permissive.
4. Build `mod_kdp_root.ko` against the matching 5.4.289 tree with exact
   vermagic, reconstructed MODVERSIONS CRCs, CFI-compatible wrappers, and
   the global stack-protector mode.
5. Build `src/poc_capmod` (`caponly.c`); use it to obtain the
   capability-only `bprm->cred` (including `CAP_SYS_MODULE`) and load the
   module with runtime addresses; verify `uid=0` and full capabilities.
6. Install Shizuku-Next and configure it for wireless-debugging start on
   boot with start-on-boot and watchdog enabled (the Samsung FOTA agent is
   absent on this model, so the system-UID start path is unavailable).
7. Build and install `src/bootroot`, launch it once, and authorize it for
   Shizuku access.
8. Place `auto_root_cmd.sh`, `mod_kdp_root.ko`, and the built PoCs in
   `/data/local/tmp`; test the chain with the app's **Run now** from a clean
   Enforcing state first.
9. Reboot with **Auto-root on boot** enabled; verify `getenforce` is
   Permissive, `/proc/modules` contains `mod_kdp_root`, and
   `/sdcard/auto_root_log.txt` ends with `uid=0(root)` and
   `AUTO_ROOT_DONE`.
10. To remove the setup, review and run
    [scripts/uninstall_all.sh](scripts/uninstall_all.sh) from a root shell
    or with adb. It stops the app, uninstalls BootRoot and Shizuku-Next,
    removes work files and grants, disables wireless debugging, clears the
    relevant accessibility entry, attempts `rmmod`, and reboots.

## How to undo

- **Temporary disable:** open BootRoot, switch **Auto-root on boot** off,
  reboot, and verify `getenforce` is Enforcing, `mod_kdp_root` is absent
  from `/proc/modules`, and `/sdcard/auto_root_log.txt` did not reappear.
- **Full uninstall:** review and run `scripts/uninstall_all.sh`. The script
  is idempotent and prints the status of every step; it ends with a reboot.
  It supports `--no-reboot`. The full destructive uninstall was deliberately
  left for an explicit device owner decision in the original research; a
  verification checklist is in
  [docs/analysis/sesion12_pulido_auto_root.md](docs/analysis/sesion12_pulido_auto_root.md).

## Known limitations

- **SELinux Permissive is required.** `finit_module` is denied under
  Enforcing for the `shell` domain even with `CAP_SYS_MODULE`; the chain
  flips `selinux_enforcing` to Permissive and leaves it there. The root
  credential has domain `u:r:kernel:s0`, so Enforcing blocks execution of
  system binaries and access to `/data/local/tmp`; a functional Enforcing
  root would need a proper `su`/`ksu` SELinux domain.
- **No persistent root or `su` daemon.** The module lives only in memory
  and is cleared by reboot; BootRoot re-runs the chain automatically on
  each boot. The root process exits after verification.
- **Boot-time window.** The auto-root chain typically completes about
  50–65 seconds after boot (measured runs: ~52 s, ~54 s, ~63 s). It relies
  on Shizuku-Next starting on wireless debugging and on the shell context.
- **CVE dependency.** Both CVE-2026-98499 and CVE-2026-99491 are public and
  fixed upstream; this vendor build lacks the fixes. A future Samsung update
  that includes them will break the chain. The module build is specific to
  this 5.4.289-qgki build (offsets, vermagic, CRCs, CFI type IDs, KDP
  addresses).
- **Reliability.** The 99491 reclaim is probabilistic and can panic on a
  bad reclaim; retries and residue checks reduce but do not eliminate the
  risk. Early boot load is the worst environment, hence the load wait and
  retries in the boot script.
- **Uninstall end-to-end test.** The full uninstall script was syntax
  checked and written for root-shell/idempotent execution, but the final
  destructive test was not executed during the polish session.
- **Specific device.** Tested only on SM-G990U3 (`G990U3UESOIZK2`). Other
  models/builds require re-derivation from their own kernel images.

## Repository layout

- [docs/writeup.md](docs/writeup.md) — full technical paper (abstract,
  mitigations, CVE ports, KDP bypass, module build, auto-trigger, limits).
- [docs/timeline.md](docs/timeline.md) — summary of the 13 research sessions.
- [docs/responsible_disclosure.md](docs/responsible_disclosure.md) — CVE
  status, fix commits, and disclosure assessment.
- [docs/analysis/](docs/analysis/) — sanitized notes and selected sanitized
  raw logs.
- [docs/images/](docs/images/) — sanitized UI screenshots from the Material
  3 Expressive BootRoot app.
- [src/](src/) — sanitized PoC/module sources and the BootRoot Gradle
  project (no binaries, keystores, APKs, Samsung source, or firmware).
- [scripts/uninstall_all.sh](scripts/uninstall_all.sh) — rollback script.
- [scripts/sanitize_check.sh](scripts/sanitize_check.sh) — PII/secret audit
  used before publication.
- [docs/post_reddit.md](docs/post_reddit.md) and
  [docs/post_xda.md](docs/post_xda.md) — short community write-ups.

## Credits and references

- Upstream CVE-2026-98499 and CVE-2026-99491 research by **woshigenm**:
  <https://github.com/woshigenm/CVE-2026-98499> and
  <https://github.com/woshigenm/CVE-2026-99491>.
- KernelSU and **Root-My-Galaxy-Payloads** for the Samsung KDP/RKP/DEFEX
  design pattern: <https://github.com/tiann/KernelSU>,
  <https://github.com/BuSung-dev/Root-My-Galaxy-Payloads>.
- **S24U-99491-RootTimer** for the capability-only KDP finding:
  <https://github.com/mense/S24U-99491-RootTimer>.
- **ghostlock-a17** for the 6.12 usermode-helper research:
  <https://github.com/mobilehackinglab/ghostlock-a17>.
- **Shizuku** and **Shizuku-Next** for the shell IPC and boot start path:
  <https://github.com/RikkaApps/Shizuku>,
  <https://github.com/rushiranpise/Shizuku-Next>.
- **UniRoot-Next**: <https://github.com/MahanYTT/UniRoot-Next>.
- **dirtyfrag**: <https://github.com/v4bel/dirtyfrag>.

See [docs/writeup.md](docs/writeup.md#12-references) for the complete
reference list, including NVD and kernel fix-commit links.

## Legal disclaimer

This repository is research and educational material for **your own
device only**. Running the chain can void warranties, brick a device,
delete data, weaken security, or violate terms of service. It is not
affiliated with Samsung, Google, or the upstream authors. Read
[DISCLAIMER.md](DISCLAIMER.md) before using anything here. It is your
responsibility to comply with local laws and to obtain explicit
authorization for any device you do not own.

## License

The combined repository is licensed under **GPL-2.0** because
`src/poc_write_5.4` and `src/poc_capmod` are derived from the GPL-2.0-only
CVE-2026-99491 research repository; the CVE-2026-98499 derivative is
MIT-licensed. See [LICENSE](LICENSE),
[LICENSES/MIT-CVE-2026-98499.txt](LICENSES/MIT-CVE-2026-98499.txt), and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). If you re-implement the
99491 write primitive from scratch, MIT or Apache-2.0 would be the
recommended license for your own clean-room code; the GPL-2.0 obligation
here applies to the existing derived sources.
