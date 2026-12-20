Sesión 13 — UI Material 3 Expressive (BootRoot) (2026-12-19)
===========================================================

RESULTADO CORTO
---------------
- BootRoot rediseñado con **Material 3 Expressive (Views, Material 1.14.0)**:
  tema `Theme.Material3Expressive.DynamicColors.DayNight.NoActionBar`,
  dynamic color, TopAppBar, card de estado, switch grande, botones pill,
  LoadingIndicator, diálogo con scroll + Copy, Snackbars, banner de Shizuku
  detenido y animaciones spring.
- Vía de compilación: **Vía B (Gradle)** — migración a proyecto Gradle
  8.14 + AGP 8.11.1, porque los recursos/dependencias de Material 1.14.0
  (cientos de XML + androidx) hacen la Vía A manual inviable.
- Funcionalidad existente intacta: toggle persiste en SharedPreferences y
  BootService hace skip/run; Run now; View log; Uninstall everything.
- Tests: toggle OFF+reboot (skip), Run now con loading, View log+Copy,
  reboot con auto-root ON, dynamic color — **todos PASS**, sin crashes/ANR.
- APK: `apk/bootroot/build/outputs/apk/release/BootRoot-release.apk`
  (versionCode 4, versionName 1.2-m3, misma firma/UID REDACTED_UID).
- Captura final: `screenshot.png` (también `logs/s13_ui_final_palette.png`).

EVALUACIÓN DE VÍA DE COMPILACIÓN
-------------------------------
- **Vía A (manual)**: Material 1.14.0 AAR tiene ~2.6 MB, `classes.jar` 2.1 MB,
  cientos de recursos (`res/layout`, `values-*`, `color-v31` con dynamic
  colors) y dependencias transitivas (androidx.appcompat, core, activity,
  cardview, coordinatorlayout, constraintlayout, recyclerview, lifecycle,
  transition, dynamicanimation, annotation, etc.). Mantener aapt2/javac/d8
  a mano exigiría resolver todos los AAR/POM y merge de recursos; no viable
  con el tiempo disponible.
- **Vía B (Gradle) — ELEGIDA**:
  - Wrapper Gradle 8.14 (copiado de Shizuku-Next) y AGP 8.11.1.
  - SDK local en `apk/android-sdk`: platform-36 (`platform-36_r02.zip`),
    build-tools 36.0.0 (`build-tools_r36_macosx.zip`), licencias.
  - JDK 17 (Temurin) en `apk/buildtools_dl/jdk`.
  - Dependencias Gradle:
    - `com.google.android.material:material:1.14.0` (incluye
      `Theme.Material3Expressive.*`, `LoadingIndicator`, `MaterialSwitch`,
      `MaterialToolbar`, `MaterialCardView`, `MaterialAlertDialogBuilder`,
      `DynamicColors`, `MaterialShapes`).
    - `androidx.appcompat:appcompat:1.7.1`
    - `androidx.core:core:1.16.0`
    - `androidx.dynamicanimation:dynamicanimation:1.1.0`
    - `dev.rikka.shizuku:api:13.1.5` y `provider:13.1.5`
  - Proyecto: `apk/bootroot/` (`settings.gradle`, `build.gradle`,
    `gradle.properties`, `local.properties`, `gradlew`, `gradle/wrapper/`,
    `src/main/java/...`, `src/main/res/values/themes.xml`,
    `src/main/AndroidManifest.xml`).
  - Build:
    `JAVA_HOME=.../jdk/Contents/Home ANDROID_HOME=.../apk/android-sdk ./gradlew assembleRelease --no-daemon`
    → BUILD SUCCESSFUL.
  - Firmado con una keystore local no distribuida; misma identidad de firma que el APK anterior (fingerprint redactado) → `adb install --no-incremental -r`
    conserva UID REDACTED_UID, permiso API_V23 y SharedPreferences.
  - Primeros errores de compilación: `colorPrimary`/`colorError` están en
    `androidx.appcompat.R.attr`, no en Material R (`colorErrorContainer` sí
    está en Material R); corregido.

CAMBIOS DE UI / IMPLEMENTACIÓN
------------------------------
- `BootRootApplication`: `DynamicColors.applyToActivitiesIfAvailable(this)`
  + log `dynamicColorAvailable`.
- `themes.xml`: `Theme.BootRoot` parent
  `Theme.Material3Expressive.DynamicColors.DayNight.NoActionBar`.
- `MainActivity` (AppCompatActivity, UI programática):
  - Root `CoordinatorLayout` (para Snackbar) + `MaterialToolbar` centrado
    "BootRoot" + ScrollView/LinearLayout.
  - Hero `BootRoot` con `TextAppearance.Material3.HeadlineLarge` (bold) y
    subtítulo BodyLarge.
  - Banner `Shizuku not running` (card errorContainer) con botón
    **Open Shizuku** (intent al paquete `moe.shizuku.privileged.api`),
    visible solo si `Shizuku.pingBinder()` es false.
  - Card de estado grande (radio 28dp, surfaceContainerHigh, padding 20dp):
    - Shizuku: `running (uid 2000)` en verde / `stopped` en gris.
    - Auto-root: `enabled` verde / `disabled` gris.
    - Último resultado: status + timestamp; si empieza por `failed`, card
      cambia a `errorContainer` y texto `onErrorContainer` (card roja).
    - Etiquetas LabelLarge, valores BodyLarge_Emphasized semibold.
  - Card de toggle (radio 24dp) con `MaterialSwitch` grande
    "Auto-root on boot" (LabelLarge 18sp) + hint ENABLED/DISABLED; escribe
    `auto_root_enabled` en SharedPreferences (sin cambios en BootService).
  - Botones M3 Expressive pill:
    - **Run now**: filled (`materialButtonStyle`), deshabilitado y texto
      "Running…" mientras corre.
    - **View log**: tonal (`materialButtonTonalStyle`).
    - **Uninstall everything**: estilo filled con fondo transparente,
      texto `colorError` (text button de error).
  - `LoadingIndicator` M3 Expressive (44dp, colorPrimary) junto a Run now;
    se muestra durante la ejecución (`loading.show()`) y se oculta al
    completar/fallar (observado por SharedPreferences listener + polling).
  - Snackbars: "Auto-root launched" al pulsar Run now, "Auto-root ejecutado"
    al completar (o "Auto-root falló: ..."), "Log copiado" al copiar log.
  - View log: `MaterialAlertDialogBuilder` con ScrollView + TextView
    monoespaciado seleccionable, botones Close y **Copy** (ClipboardManager);
    lee primero el log interno guardado por BootService
    (`files/auto_root_log.txt`), y si no existe intenta `cat
    /sdcard/auto_root_log.txt` vía Shizuku.
  - Uninstall everything: `MaterialAlertDialogBuilder` de confirmación y
    lanza `/data/local/tmp/uninstall_all.sh` vía Shizuku con
    `nohup setsid ... > /sdcard/uninstall_all_log.txt 2>&1 &` (sin ejecutar
    en esta sesión).
  - Motion: `SpringAnimation`/`SpringForce` de androidx.dynamicanimation con
    parámetros expresivos (damping 0.8, stiffness 380) en hero y status card
    al aparecer/cambiar estado; LoadingIndicator/Switch/Botones usan las
    animaciones M3 Expressive del tema.
- `MainActivity`: eliminado el extra `run=true` (ya no se usa para tests; se
  prueba con el botón UI). `BootReceiver.TEST` sigue disponible con
  `force=true` para pruebas por adb; log ahora incluye action.
- `BootService`, SharedPreferences (`bootroot`: `auto_root_enabled`,
  `last_status`, `last_time`), `auto_root_cmd.sh`, `uninstall_all.sh` sin
  cambios funcionales.

TESTS
-----
### Toggle OFF + reboot (PASS)
- UI: switch checked=false, `Disabled — will be skipped on boot`.
- Reboot 20:41:11; `boot_completed=1` 20:41:42.
- Resultado: `Enforcing`, sin `mod_kdp_root`, sin `/sdcard/auto_root_log.txt`,
  sin procesos root/exploit; UI `disabled (boot skipped) · 2026-12-19
  20:42:08`; Shizuku auto-arrancó como shell 2000 (no root).

### Run now con loading indicator (PASS)
- Toggle ON; Run now pulsado en estado limpio (Enforcing, sin módulo) a las
  20:43:45.
- Durante: botón "Running…", `LoadingIndicator` visible (captura
  `logs/s13_ui_running.png`) y Snackbar "Auto-root launched".
- Fin 20:44:17: `uid=0(root)`, `Permissive`, `mod_kdp_root` cargado,
  `AUTO_ROOT_DONE`, `capmod_rc=0`, status `completed (uid=0, Permissive)`.
  Logcat BootRoot: `auto-root status: completed (uid=0, Permissive)`.
- Captura completada: `logs/s13_ui_completed.png`.

### View log + Copy (PASS)
- Diálogo `auto_root_log.txt` con el log completo (verificado `uid=0(root)` y
  `AUTO_ROOT_DONE`; `logs/s13_ui_log_dialog.png`).
- Botón Copy → Snackbar **"Log copiado"** verificado por uiautomator
  (`logs/s13_ui_log_copied.png`).

### Reboot con auto-root ON (PASS)
- Reboot 20:51:02; `boot_completed=1` 20:51:35; `shizuku_server` PID 7754
  20:52:02; log 20:52:06 → `auto_root end` **20:52:27**.
- Resultado: `Permissive`, `mod_kdp_root` cargado, `uid=0(root)`,
  `CapPrm/CapEff/CapBnd=0x0000003fffffffff`, `AUTO_ROOT_DONE`; UI
  `completed (uid=0, Permissive) · 2026-12-19 20:52:27`.
- Raw: `logs/s13_test_final_auto_root_log.txt`.

### Dynamic color (PASS, con matiz Samsung)
- `DynamicColors.isDynamicColorAvailable()` = true y log
  `dynamicColor=true`.
- Se cambió el wallpaper a una imagen naranja de prueba con
  `WallpaperCropActivity`; el seed de `SemWallpaperManagerService` cambió a
  naranja (`0xFFEF8500`), pero la app seguía con la paleta azul/lavanda
  porque Samsung no actualizó los `system_accent` de Material sin su motor
  de paleta.
- Se cambió además el wallpaper desde Samsung Dressroom
  (`WallpaperLibraryActivity` → wallpaper "Carlino… fondo naranja" →
  EditMainActivity → Hecho) y se activó la **Paleta de colores** de Samsung
  (`ColorThemeSettingActivity`: switch "Paleta de colores" ON, "Color 2",
  Aplicar → "Se aplicó el efecto Color 2").
- Tras recrear la Activity de BootRoot (sin force-stop), la paleta cambió de
  azul/lavanda a **naranja/dorado** (capturas comparativas:
  `logs/s13_ui_main.png` vs `logs/s13_ui_dynamic_palette.png` /
  `screenshot.png`). Dynamic color funcional.

### Crashes/ANR
- Sin `FATAL EXCEPTION` ni `ANR in dev.local.bootroot` en logcat tras las
  pruebas (`grep` vacío). Sin panic.

INCIDENCIAS / NOTAS
-------------------
- En Android 16, tras `adb force-stop` y relanzar la app, el sistema entrega
  el `BOOT_COMPLETED` diferido pendiente (logcat
  `BOOT_COMPLETED_BROADCAST_COMPLETION_LATENCY_REPORTED receiversSize:1`),
  lo que hace que `BootReceiver` arranque `BootService` (y si el toggle está
  ON, ejecute auto-root) aunque se abra la Activity manualmente. No es un
  fallo de la UI; es comportamiento diferido del sistema al salir de stopped.
  Se eliminó el extra `run=true` de MainActivity para no añadir otro disparo.
  Para lanzar la UI sin disparar BootService, no hacer force-stop previo.
- El wallpaper/paleta del dispositivo quedaron cambiados durante el test:
  wallpaper integrado de Dressroom ("Carlino… fondo naranja") y paleta
  Samsung "Color 2" activada; paleta de BootRoot en naranja/dorado.
- `adb install --no-incremental` usado siempre (el incremental tumba
  system_server en este dispositivo, lección Sesión 11).
- Sin cambios en `/system` ni particiones; sin `rmmod`; `mod_kdp_root` sigue
  cargado en memoria; sin shell root abierta.

ESTADO FINAL
------------
- Dispositivo estable, **Permissive**, `mod_kdp_root` cargado,
  `shizuku_server` PID 7754 (shell uid 2000), BootRoot 1.2-m3 (versionCode 4,
  uid REDACTED_UID) con toggle ON y auto-root funcional.
- Sin proceso root abierto; sin panic; sin crashes/ANR.
- Artefactos:
  - Fuente: `apk/bootroot/src/main/...`
  - APK: `apk/bootroot/build/outputs/apk/release/BootRoot-release.apk`
  - Capturas: `screenshot.png`, `logs/s13_ui_main.png`,
    `logs/s13_ui_running.png`, `logs/s13_ui_completed.png`,
    `logs/s13_ui_log_dialog.png`, `logs/s13_ui_dynamic_palette.png`,
    `logs/s13_ui_final_palette.png`.
  - Log auto-root final: `logs/s13_test_final_auto_root_log.txt`.
