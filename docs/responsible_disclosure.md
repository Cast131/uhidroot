# Responsible disclosure status

Last checked: 2026-12-19 (NVD API queries against
`services.nvd.nist.gov/rest/json/cves/2.0`).

## CVEs used by this chain

| CVE | Component | NVD published | NVD status at check | CVSS | Public fix |
|---|---|---|---|---|---|
| CVE-2026-98499 | HID/Wacom: OOB read in `wacom_wac_pen_serial_enforce()` | 2026-10-18 | Received | 3.1: 8.1 HIGH | Upstream `9aa237cf66495b2426ddde8532e9b08a0ed83aaa`; stable refs include `eaa7d29341ef4b91e84ad097562982288a7c376c` |
| CVE-2026-99491 | HID/Wacom: UAF in `wacom_intuos_pad` (dangling sibling `touch_input`) | 2026-11-19 | Received | Not provided in NVD JSON at check time | Upstream `ef32877368a7013c060ef6bd03a30b6da2fe0c41`; 6.12 backport `1178927ffa54a1f9e52fa4e5974862023237fce6` |

NVD pages:

- <https://nvd.nist.gov/vuln/detail/CVE-2026-98499>
- <https://nvd.nist.gov/vuln/detail/CVE-2026-99491>

Public upstream research repositories by the CVEs' author:

- <https://github.com/woshigenm/CVE-2026-98499>
- <https://github.com/woshigenm/CVE-2026-99491>

NVD's reference list for both CVEs contains the corresponding
`git.kernel.org/stable/c/...` fix commits. The listing above records the
upstream commit named by the upstream README and the stable commit used by
the 6.12 backport; consult NVD for the full set of stable backports.

## Target device status

- Device: SM-G990U3 (`r9q`), Android 16 / One UI 8.
- Kernel/build: `5.4.289-qgki-32192773-abG990U3UESOIZK2` (`G990U3UESOIZK2`),
  reported patch level 2026-11-05.
- The build was empirically vulnerable to **both** CVEs during this
  research (the leak and write primitives succeeded), so the fixes are not
  backported into this vendor build despite the public fix commits.
- No `com.sdet.fotaagent` package exists on this device; the auto-trigger
  uses Shizuku-Next's wireless-debugging start path instead of the Samsung
  system-UID start path.

## Is anything here an undisclosed 0-day?

**No undisclosed kernel memory-corruption 0-day is included in this
repository.** The chain relies on two public CVEs with public upstream
fixes and NVD entries:

1. CVE-2026-98499 is used only for KASLR/heap disclosure.
2. CVE-2026-99491 is used for the constrained 8-byte write to Samsung's
   global `selinux_enforcing` and for the capability-only credential patch.

The remaining step is a Samsung-specific abuse of the legitimate KDP
(EL2) credential API: after obtaining `CAP_SYS_MODULE` through the public
write primitive and placing SELinux in Permissive, a minimal unsigned
module calls `prepare_ro_creds` + `kdp_assign_pgd` and synchronizes DEFEX.
That is a vendor-design/exploitation technique, not a separate memory
safety vulnerability or an undisclosed 0-day. It has not been assigned a
CVE. If further vendor hardening is desired, this KDP module-load behavior
can be reported to Samsung's security response team; it does not block
publication of the already-public CVE chain.

## Publication record

- Upstream research commit snapshots used here were dated 2026-11-26
  (license/SPDX header commit).
- This work was performed on 2026-12-19 in the lab and is published after
  both NVD records were already public (2026-10-18 and 2026-11-19).
- No embargoed vulnerability, private crash report, or unpublished
  exploit chain is disclosed by this repository.
- Before publishing, re-check the NVD status values and fix references;
  "Received" is the NVD status at the time of the 2026-12-19 query and can
  change to "Analyzed" or an updated CVSS later.
