# BootRoot (app Android)

Proyecto Gradle de `dev.local.bootroot`, una pequeña app de Android 16 que:

- expone una UI Material 3 Expressive con switch `auto_root_enabled`,
  Run now, View log y Uninstall everything;
- en `BOOT_COMPLETED` inicia un foreground service `specialUse` que espera
  el binder de Shizuku y ejecuta `/data/local/tmp/auto_root_cmd.sh` como
  usuario `shell` mediante `Shizuku.newProcess`;
- guarda el estado en SharedPreferences privadas de la app.

## Build

Requisitos: JDK 17, Android SDK platform 36, build-tools 36.0.0 y Gradle
8.14 (el wrapper está incluido). Copia `local.properties.example` a
`local.properties` con tu ruta del SDK y ejecuta:

```bash
./gradlew assembleRelease
```

La firma no está configurada intencionalmente. Crea tu propia keystore
local (no la subas al repo ni sus contraseñas). El release original se
firmó con una keystore privada de investigación y se instaló con
`adb install --no-incremental -r` porque la instalación incremental
provocaba crashes de `system_server` en el dispositivo de prueba.

La app solicita `moe.shizuku.manager.permission.API_V23` e incluye
`rikka.shizuku.ShizukuProvider`. Autoriza la app en Shizuku-Next (o añade
`{"uid": <app uid>, "flags": 2, "packages": ["dev.local.bootroot"]}` a la
configuración de Shizuku) antes de depender de la ejecución automática en
boot. Los scripts y rutas auxiliares usados por el boot están en
`/data/local/tmp`; consulta `../../docs/writeup.md` y
`../../scripts/uninstall_all.sh`.
