Sesión 12 — Pulido del auto-root: toggle on/off, uninstall y reversión (2026-12-19)
====================================================================================

RESULTADO CORTO
---------------
- BootRoot ahora tiene UI con toggle persistente (`auto_root_enabled`,
  default true), estado de Shizuku, último resultado de auto-root, botones
  **Run now**, **View log** y **Uninstall everything**.
- Tests 1, 2 y 3: **PASS**.
  - Test 1 (OFF + reboot): NO se auto-rootea (Enforcing, sin módulo, sin log).
  - Test 3 (Run now sin reboot, desde Enforcing limpio): uid=0, Permissive,
    módulo cargado.
  - Test 2 (ON + reboot): auto-root de Sesión 11 intacto (uid=0, Permissive).
- Test 4 (uninstall completo): **NO ejecutado** — requiere confirmación
  explícita del usuario. Script creado y validado con `sh -n`, sin ejecutar.
- Estado final: auto-root funcional; Permissive; `mod_kdp_root` cargado;
  `shizuku_server` activo; toggle ON; sin shell root abierta; sin panic.

CAMBIOS EN BOOTROOT (dev.local.bootroot)
----------------------------------------
Fuente: `apk/bootroot/` (`MainActivity.java`, `BootReceiver.java`,
`BootService.java`, `AndroidManifest.xml`). APK: `apk/bootroot/bootroot.apk`.

Persistencia (SharedPreferences privadas de la app, nombre `bootroot`):
- `auto_root_enabled` (boolean, default `true`)
- `last_status` (string; p.ej. `completed (uid=0, Permissive)`, `disabled (boot skipped)`)
- `last_time` (string `yyyy-MM-dd HH:mm:ss`)

MainActivity (UI programática, sin recursos XML):
- Switch **Auto-root enabled** (escribe `auto_root_enabled`).
- TextView de estado: ENABLED/DISABLED (se aplica en el próximo boot).
- TextView **Shizuku: running (uid 2000)** / not running (consulta
  `Shizuku.pingBinder()` y `Shizuku.getUid()` en hilo).
- TextView **Last auto-root: <last_status> (<last_time>)**.
- Botón **Run now**: arranca `BootService` con `force=true` (corre aunque el
  toggle esté OFF; el toggle solo controla el auto-arranque de boot).
- Botón **View log**: muestra el log guardado por la app en
  `files/auto_root_log.txt` (copiado por BootService desde
  `/sdcard/auto_root_log.txt` tras cada ejecución, vía Shizuku).
- Botón **Uninstall everything**: diálogo de confirmación y, si se acepta,
  lanza `/data/local/tmp/uninstall_all.sh` mediante Shizuku usando
  `nohup setsid ... > /sdcard/uninstall_all_log.txt 2>&1 &` (el script
  reinicia al final).

BootService:
- Siempre llama `startForeground(..., FOREGROUND_SERVICE_TYPE_SPECIAL_USE)`
  antes de decidir (requisito FGS).
- Lee `auto_root_enabled`. Si `!force && !enabled`: escribe en logcat
  `auto-root disabled`, guarda `last_status=disabled (boot skipped)` y se
  detiene sin ejecutar nada.
- Si ejecuta: espera binder, reintenta `checkSelfPermission()`, lanza
  `/system/bin/sh /data/local/tmp/auto_root_cmd.sh` vía `Shizuku.newProcess`,
  guarda el log en `files/auto_root_log.txt` y fija `last_status`:
  `completed (uid=0, Permissive)` si el log contiene `AUTO_ROOT_DONE`,
  `Permissive` y `uid=0`; si no, `completed?`/`failed (rc=...)`.

BootReceiver:
- `BOOT_COMPLETED` → `startForegroundService(BootService)` (sin `force`).
- Acción de test `dev.local.bootroot.TEST` → `force=true` (pruebas por adb).

Build/instalación:
- Se añadió `core-lambda-stubs.jar` de build-tools al bootclasspath de javac
  (sin él: `cannot find symbol LambdaMetafactory`).
- `aapt2 link`, `javac -source 8 -target 8`, `d8`, `zipalign`, `apksigner`.
- Instalado con `adb install --no-incremental -r apk/bootroot/bootroot.apk`
  (recordatorio Sesión 11: incremental tumba system_server).
- Permiso mantenido: `moe.shizuku.manager.permission.API_V23` granted=true.
- Grant Shizuku vigente: uid REDACTED_UID, flags=2, paquete `dev.local.bootroot`.

TESTS DE REGRESIÓN
------------------
Nota de orden: Test 3 se ejecutó después de Test 1 y antes de Test 2 para
partir de estado limpio (Enforcing, sin módulo) y así validar “Run now” de
verdad. Test 2 dejó el dispositivo en el estado final auto-rooteado.

### Test 1 — toggle OFF + reboot → NO auto-root (PASS)
1. UI: tap en switch → uiautomator:
   `Switch checked=false 'Auto-root enabled'`
   `State: DISABLED (will be skipped on boot)`
2. `rm -f /sdcard/auto_root_log.txt; logcat -c; adb reboot` (20:19:57).
3. `boot_completed=1` 20:20:30; Shizuku auto-arrancó (PID 7673, 20:20:59);
   BootRoot process 8076 apareció brevemente (~20:21:03) y se detuvo.
4. Verificación:
   - `getenforce` → **Enforcing**
   - `/proc/modules` → **sin mod_kdp_root** (`mod=0`)
   - `/sdcard/auto_root_log.txt` → **no existe**
   - sin procesos `poc_capmod`/`poc_write`/root
   - UI BootRoot: `Last auto-root: disabled (boot skipped)  (2026-12-19 20:21:01)`
     y `State: DISABLED`.
   - El branch de BootService registra `Log.i("BootRoot", "auto-root disabled")`.

### Test 3 — toggle ON + Run now sin reboot (PASS)
1. UI: switch ON → `Switch checked=true`,
   `State: ENABLED (will run on next boot)`.
2. Tap **RUN NOW** (coord 540,997) desde estado Enforcing/sin módulo.
3. Resultado (20:23:46 → 20:23:49):
   - `slide = 0x1b8000`
   - `write_selinux_rc=0 enforce=Permissive`
   - `finit_module(/data/local/tmp/mod_kdp_root.ko): ret=0 errno=0`
   - `uid=0(root) ... context=u:r:kernel:s0`, `Permissive`,
     `Uid/Gid 0`, `CapPrm/CapEff/CapBnd=0x0000003fffffffff`
   - `AUTO_ROOT_DONE`, `capmod_rc=0`, `capmod_ok=1`
   - logcat BootRoot: `auto-root status: completed (uid=0, Permissive)`
   - UI: `Last auto-root: completed (uid=0, Permissive)  (2026-12-19 20:23:49)`
   - Botón **View log**: diálogo `auto_root_log.txt` con el log completo;
     contiene `uid=0(root)` y `AUTO_ROOT_DONE`.

### Test 2 — toggle ON + reboot → SÍ auto-root (PASS)
1. Toggle ON (ya activado en Test 3); se limpió
   `/sdcard/auto_root_log.txt` y se reinició (20:24:20).
2. `boot_completed=1` 20:24:53; `shizuku_server` PID 7758 20:25:23;
   log creado 20:25:23; `auto_root end` **20:25:56**.
3. Verificación:
   - `getenforce` → **Permissive**
   - `/proc/modules` → `mod_kdp_root 24576 0 - Live ... (O)`
   - Log (`logs/s12_test2_auto_root_log.txt`): `uid=0(root)`, `Permissive`,
     `CapPrm/CapEff/CapBnd=0x0000003fffffffff`, `AUTO_ROOT_DONE`
   - `shizuku_server` PID 7758 (shell), `dev.local.bootroot` cacheado.
   - UI: `Last auto-root: completed (uid=0, Permissive)  (2026-12-19 20:25:56)`.

### Test 4 — uninstall_all.sh (NO EJECUTADO / PENDIENTE DE CONFIRMACIÓN)
- Regla: no ejecutar uninstall completo sin confirmación explícita.
- `scripts/uninstall_all.sh` → copia en `/data/local/tmp/uninstall_all.sh`.
- Sintaxis validada en host y dispositivo: `sh -n ...` → rc=0.
- No se ejecutó; no se perdió el auto-root funcional.

CÓMO DESACTIVAR / REACTIVAR EL AUTO-ROOT
----------------------------------------
Desactivar temporalmente:
1. Abrir **BootRoot** (`dev.local.bootroot/.MainActivity`).
2. Apagar switch **Auto-root enabled**; verificar
   `State: DISABLED (will be skipped on boot)`.
3. `adb reboot` (o reiniciar manualmente).
4. Verificar:
   - `adb shell getenforce` → `Enforcing`
   - `adb shell cat /proc/modules | grep mod_kdp_root` → vacío
   - `adb shell ls /sdcard/auto_root_log.txt` → no existe
   - En BootRoot: `Last auto-root: disabled (boot skipped)`.
   (Shizuku-Next puede seguir arrancando como shell uid 2000; no es root.)

Reactivar:
1. Abrir BootRoot y encender **Auto-root enabled**; verificar `State: ENABLED`.
2. Reiniciar; esperar ~1 min; verificar `getenforce` → `Permissive`,
   `/proc/modules` contiene `mod_kdp_root`, y log con `AUTO_ROOT_DONE`.

Ejecutar sin reboot:
- Abrir BootRoot → botón **Run now**. Útil con el dispositivo en Enforcing y
  sin `mod_kdp_root` cargado. Si el módulo ya está cargado, la recarga fallará
  (el módulo no se puede cargar dos veces); para una prueba limpia, reiniciar
  con el toggle OFF o desde un estado sin módulo.

UNINSTALL LIMPIO (PROCEDIMIENTO)
--------------------------------
Script: `/data/local/tmp/uninstall_all.sh` (fuente `scripts/uninstall_all.sh`).
Idempotente; cada paso imprime su estado; admite `--no-reboot` para pruebas.

Pasos que ejecuta:
a) `am force-stop dev.local.bootroot`
b) `pm uninstall dev.local.bootroot`
c) detecta y desinstala paquetes con `shizuku` (`moe.shizuku.privileged.api`)
d) `rm -rf /data/local/tmp/auto_root* /data/local/tmp/poc_* /data/local/tmp/mod_*.ko`
   (+ helpers de sesiones previas) y logs `/sdcard/auto_root_log.txt`
e) intenta revocar `WRITE_SECURE_SETTINGS` (si la app ya se desinstaló,
   reporta ausencia; el permiso desaparece con el uninstall)
f) `settings put global adb_wifi_enabled 0`
g) quita solo componentes de Shizuku/BootRoot de
   `enabled_accessibility_services` (conserva otras apps); si la lista queda
   vacía borra el setting y pone `accessibility_enabled 0`
h) `rm -f /data/user_de/0/com.android.shell/shizuku.json /data/system/shizuku.json`
   (el path real de Shizuku-Next es el primero; el segundo es fallback)
i) `rmmod` de todos los módulos `mod_kdp_root*` y `mod_test` presentes en
   `/proc/modules` (requiere root/CAP_SYS_MODULE; si falla, el reboot los quita)
j) limpieza extra de restos de Termux de Sesión 11 (`.rish`,
   `.termux/boot/10_auto_root.sh`), y `reboot` (salvo `--no-reboot`).

Ejecución recomendada (desde shell root, con auto-root activo):
```
adb shell
# obtener shell root temporal (flujo Sesión 8/11) o lanzar desde root shell:
sh /data/local/tmp/uninstall_all.sh
```
Alternativa desde adb (algunos pasos requieren root; el script reporta qué
falló y el reboot limpia módulos):
```
adb shell sh /data/local/tmp/uninstall_all.sh
```
Botón **Uninstall everything** en BootRoot: pide confirmación y lanza el script
vía Shizuku (`nohup setsid ... > /sdcard/uninstall_all_log.txt 2>&1 &`).
Nota: al ejecutarse desde la app, el `force-stop` puede cortar el cliente
Shizuku; por eso se lanza desacoplado con `setsid`/`nohup`. Para un uninstall
completo con `rmmod` garantizado, ejecutarlo desde shell root.

Verificación post-uninstall (tras el reboot):
```
adb shell getenforce                         # Enforcing
adb shell cat /proc/modules | grep -E 'mod_kdp_root|mod_test'  # vacío
adb shell pm list packages | grep -E 'shizuku|bootroot'       # vacío
adb shell ls -la /data/local/tmp             # sin auto_root*/poc_*/mod_*.ko
adb shell settings get global adb_wifi_enabled                 # 0
adb shell getprop service.adb.tls.port        # vacío
```
Si `adb_wifi_enabled` no queda en 0 por el write directo, desactivar
“Depuración inalámbrica” desde Opciones de desarrollador y reiniciar.

INCIDENCIAS
-----------
- Build Java: error `cannot find symbol LambdaMetafactory` al usar lambdas;
  solucionado añadiendo `build-tools/android-14/core-lambda-stubs.jar` al
  bootclasspath de javac.
- En la captura de logcat de Test 1, `timeout` no existe en macOS y el buffer
  rotó; la evidencia del skip quedó en la UI de BootRoot
  (`disabled (boot skipped)` con timestamp) y en el código (`Log.i("BootRoot",
  "auto-root disabled")`). El dispositivo no se auto-rooteó (Enforcing, sin
  módulo, sin log).
- Test 4 pendiente de confirmación explícita; no se ejecutó.
- Sin panic ni reboot inesperado; sin cambios en /system ni particiones.
- No se hizo `rmmod`; `mod_kdp_root` sigue cargado en memoria.
