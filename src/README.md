# Source layout

- `poc_leak_5.4/` — CVE-2026-98499 KASLR/heap leak port (MIT, derived from
  `woshigenm/CVE-2026-98499`).
- `poc_write_5.4/` — minimal CVE-2026-99491 write primitive for selinux_only
  (GPL-2.0-only, derived from `woshigenm/CVE-2026-99491`).
- `poc_capmod/` — capability-only `bprm->cred` patch + module loader
  (GPL-2.0-only, derived from `woshigenm/CVE-2026-99491`).
- `mod_kdp_root/` — minimal Samsung KDP RO-cred module (GPL-2.0-only).
- `bootroot/` — Gradle project for the Android BootRoot manager app
  (Material 3 Expressive UI; no keystore, APK, or local SDK path included).

No prebuilt binaries, `.ko`, APK, keystore, firmware, `boot.img`, or
`kernel.elf` are included in this repository. See `../README.md`,
`../docs/writeup.md`, and `../THIRD_PARTY_NOTICES.md`.
