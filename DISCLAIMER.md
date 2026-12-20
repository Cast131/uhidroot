# Disclaimer

This repository and its contents are provided for **security research and
education on devices you own**, and only where you have explicit
authorization to test them.

- **Own device only.** Do not run this chain against a device you do not
  own or do not have permission to modify. Unauthorized access to devices
  and networks is illegal in many jurisdictions.
- **No warranty.** The software and documentation are provided “AS IS”,
  without warranty of any kind, express or implied, including but not
  limited to warranties of merchantability, fitness for a particular
  purpose, and non-infringement.
- **Risk of damage.** Kernel exploitation, module loading, SELinux
  changes, and reboots can brick a device, corrupt data, trigger security
  or warranty mechanisms (including Knox), or leave the device in a less
  secure state. The authors are not responsible for any damage, data loss,
  device failure, warranty voiding, or legal consequences.
- **Not a persistent root.** This chain produces an ephemeral in-memory
  root process and re-applies it at boot; it leaves SELinux Permissive and
  does not install a classic `su` daemon or KernelSU. Read the limitations
  in [docs/writeup.md](docs/writeup.md) before use.
- **Vulnerability dependency.** The chain depends on publicly disclosed
  kernel vulnerabilities (CVE-2026-98499 and CVE-2026-99491) and on vendor
  behavior that may be patched at any time. A firmware update can break the
  chain or change the device state.
- **No affiliation.** This project is not affiliated with, endorsed by, or
  supported by Samsung, Google, the Android Open Source Project, Shizuku,
  KernelSU, or the upstream CVE researchers. All third-party works remain
  under their respective licenses; see
  [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Compliance.** You are responsible for complying with all applicable
  laws, regulations, terms of service, and warranty conditions in your
  jurisdiction. Do not use this material to gain unauthorized access,
  bypass security of third-party systems, or cause harm.

If you do not agree with these terms, do not use this repository.
