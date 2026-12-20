# BootRoot (Android app)

Gradle project for `dev.local.bootroot`, a small Android 16 app that:

- exposes a Material 3 Expressive UI with an `auto_root_enabled` switch,
  Run now, View log, and Uninstall everything;
- on `BOOT_COMPLETED` starts a `specialUse` foreground service which waits
  for the Shizuku binder and runs `/data/local/tmp/auto_root_cmd.sh` as the
  shell user via `Shizuku.newProcess`;
- stores status in app-private SharedPreferences.

## Build

Requirements: JDK 17, Android SDK platform 36, build-tools 36.0.0, Gradle
8.14 (the wrapper is included). Copy `local.properties.example` to
`local.properties` with your SDK path, then run:

```bash
./gradlew assembleRelease
```

Signing is intentionally not configured. Create your own keystore locally
(do not commit it or its passwords). The original release was signed with a
private research keystore and installed with `adb install --no-incremental -r`
because incremental install triggered system_server crashes on the test
device.

The app requests `moe.shizuku.manager.permission.API_V23` and embeds
`rikka.shizuku.ShizukuProvider`. Authorize the app in Shizuku-Next (or add
`{"uid": <app uid>, "flags": 2, "packages": ["dev.local.bootroot"]}` to
Shizuku's config) before relying on unattended boot execution. The scripts
and helper paths used by the boot job are in `/data/local/tmp`; see
`../../docs/writeup.md` and `../../scripts/uninstall_all.sh`.
