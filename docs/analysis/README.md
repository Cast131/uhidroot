# Analysis notes and sanitized logs

This directory contains sanitized copies of the private research notes and
selected raw logs that support [../writeup.md](../writeup.md).

## Sanitization applied

The following categories were removed or replaced before publication:

- ADB serial number and local device identifiers → `REDACTED_SERIAL` /
  neutral wording.
- Local username and host paths → `~/` / `REDACTED_USER`.
- Private IPv4 addresses → `REDACTED_IP`.
- Wi-Fi SSID and MAC/BSSID values → `REDACTED_SSID` / `REDACTED_MAC`.
- App-installed UID and package-specific process identifiers →
  `REDACTED_UID` / `u0_aREDACTED`.
- Local signing certificate fingerprint/keystore references → removed or
  described without secrets.
- Personal handles and email addresses → redacted; public upstream project
  credits are kept in `THIRD_PARTY_NOTICES.md` and `docs/writeup.md`.
- Raw logs containing serial/IP output were copied only after redaction;
  large raw logs and unrelated logs were left out entirely.

No wireless-debugging authorization secrets, auth tokens, private keys, keystore passwords, or personal account information remain in this directory. The public
`scripts/sanitize_check.sh` scans the tree for these categories.

## Files

- `base_validation.txt` — `kernel.elf` base/entry validation.
- `symbols_initial.txt` — initial kallsyms lookup.
- `wacom_findings.txt` — Wacom inlining/offset notes.
- `uhid_worker_offset.txt` — `uhid_device.worker` / `waitq` offsets.
- `cred_selinux_offsets.txt` — 5.4 `cred`/SELinux offsets.
- `cve_99491_analysis.txt` — 5.4 CVE-2026-99491 analysis.
- `trace_empirical.txt` — tracefs `prepare_creds` oracle format.
- `sesion7_*.txt` — KDP analysis, capability-only pivot, KernelSU/usermodehelper notes.
- `sesion8_kdp_root.txt` — minimal KDP module build and result.
- `sesion9_shell_enforcing.txt` — root shell and Enforcing findings.
- `sesion10_enforcing_fds.txt` — fresh-fd/PTY/Enforcing findings.
- `sesion11_auto_trigger.txt` — Shizuku-Next + BootRoot boot chain.
- `sesion12_pulido_auto_root.md` — toggle, log, uninstall, rollback.
- `sesion13_m3_expressive.md` — Gradle/Material 3 Expressive redesign.
- `logs/` — ten selected sanitized raw logs from the key stages.
