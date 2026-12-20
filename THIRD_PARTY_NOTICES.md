# Third-party notices and attribution

This repository contains research code derived from or dependent on
third-party projects. No firmware, Samsung source, prebuilt `.ko`, APK,
keystore, or upstream binaries are redistributed here.

## CVE-2026-98499 (MIT)

- Upstream: `woshigenm/CVE-2026-98499` — <https://github.com/woshigenm/CVE-2026-98499>
- License: MIT, Copyright (c) 2026 woshigenm.
- Files derived: `src/poc_leak_5.4/poc.c` (5.4 offset and CFI-thunk slide
  adaptation; the upstream copyright notice is preserved).
- License text: [LICENSES/MIT-CVE-2026-98499.txt](LICENSES/MIT-CVE-2026-98499.txt).

## CVE-2026-99491 (GPL-2.0-only)

- Upstream: `woshigenm/CVE-2026-99491` — <https://github.com/woshigenm/CVE-2026-99491>
- License: GPL-2.0-only, Copyright (C) 2026 woshigenm.
- Files derived:
  - `src/poc_write_5.4/selinux_only.c` (5.4 adaptation of the write
    primitive and selinux-only driver)
  - `src/poc_capmod/caponly.c` (5.4 adaptation of the capability-only
    credential pivot and module loader)
- License text: [LICENSE](LICENSE) (GPL-2.0). The derived files carry
  GPL-2.0-only SPDX headers and attribution.

## Kernel module

- `src/mod_kdp_root/mod_kdp_root.c` is original code for this project,
  licensed GPL-2.0; `MODULE_LICENSE("GPL")` is required for Linux kernel
  module compatibility. The design follows the public Samsung KDP pattern
  documented in KernelSU and `Root-My-Galaxy-Payloads`; no KernelSU code is
  included.

## BootRoot Android app

- `src/bootroot/` is original code for this project, licensed GPL-2.0.
- Build/runtime dependencies fetched by Gradle (not bundled in this
  repository): Material Components for Android 1.14.0, AndroidX AppCompat
  1.7.1, AndroidX Core 1.16.0, AndroidX DynamicAnimation 1.1.0, Shizuku API
  and Provider 13.1.5. Those projects are distributed under their own
  licenses (principally Apache-2.0 for AndroidX/Material Components and
  Apache-2.0 for Shizuku API; see their repositories for exact notices).
- The Gradle wrapper (`gradlew`, `gradlew.bat`, `gradle/wrapper/*`) is from
  Gradle, licensed Apache-2.0.

## Referenced but not redistributed

The following community projects were consulted for design/context only;
their source and binaries are not included:

- KernelSU — <https://github.com/tiann/KernelSU> (GPL-3.0)
- Root-My-Galaxy-Payloads — <https://github.com/BuSung-dev/Root-My-Galaxy-Payloads>
- S24U-99491-RootTimer — <https://github.com/mense/S24U-99491-RootTimer>
- ghostlock-a17 — <https://github.com/mobilehackinglab/ghostlock-a17>
- Shizuku — <https://github.com/RikkaApps/Shizuku> and Shizuku-Next —
  <https://github.com/rushiranpise/Shizuku-Next> (Apache-2.0)
- UniRoot-Next — <https://github.com/MahanYTT/UniRoot-Next>
- dirtyfrag — <https://github.com/v4bel/dirtyfrag>

## License note

The recommended permissive license for clean-room original code would be
MIT or Apache-2.0. This repository as a whole is GPL-2.0 because
`src/poc_write_5.4` and `src/poc_capmod` are derivative works of the
GPL-2.0-only CVE-2026-99491 repository. The MIT-licensed CVE-2026-98499
portion remains compatible with GPL-2.0 and its notice is reproduced in
`LICENSES/MIT-CVE-2026-98499.txt`. Anyone reusing only the original
BootRoot/module/leak code should check the notices and choose a compatible
license for their own clean-room work.
