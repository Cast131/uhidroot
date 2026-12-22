# Cronología de las sesiones de investigación

Las Sesiones 1–13 se realizaron el 2026-12-19 y las Sesiones 14–18 el
2026-12-19/21, en un SM-G990U3 propio con Android 16 / One UI 8, kernel
5.4.289-qgki, build `G990U3UESOIZK2`. El trabajo se hizo en un repositorio
de laboratorio privado; el repositorio público contiene fuentes
sanitizadas, notas de análisis, logs crudos seleccionados y capturas de la
UI.

| Sesión | Enfoque | Resultado |
|---:|---|---|
| 1 | Entorno y reconocimiento | Inventario de herramientas, superficie ADB, comprobaciones de SELinux/config, clones shallow de repos de la comunidad, búsqueda de firmware |
| 2 | Extracción del kernel y símbolos | Extracción de `kernel.elf` desde `boot.img.lz4`, reconstrucción de kallsyms, instalación de `vmlinux-to-elf`, `lz4` y NDK r30 |
| 3 | Análisis Wacom/HID | Validación de base, identificación de rutas Wacom inlined y símbolos de `uhid_device_add_worker`; no hay módulo `hid_wacom` separado en vendor ramdisk |
| 4 | Leak 5.4 de CVE-2026-98499 | Port del OOB read de Wacom; offsets 5.4 de `uhid_device` (índices 1096/1097, 2284/2285) y cálculo del slide con thunk CFI |
| 5 | Escritura 5.4 de CVE-2026-99491 | Port de la UAF/escritura con spray de skb y `input_dev`; offsets 5.4 de `input_dev` y global `selinux_enforcing` de Samsung; primer cambio a Permissive |
| 6-bis | Oráculo tracefs + primer intento KDP | Reparación del trigger tracefs `rss_stat`; descubrimiento de que KDP convierte las creds en objetos read-only protegidos por EL2; el parche de identidad con doble lease provocó reinicio y no se reintentó |
| 7 | Análisis del bypass KDP | Descartado el forging de usermode-helper; demostrado el parche capability-only de `bprm->cred` (`CapEff=0x0005000e0005000e`) que evita el panic de identidad de EL2; KernelSU no tiene build 5.4; plan de módulo KDP mínimo |
| 8 | Módulo KDP mínimo | Obtención del árbol 5.4.289 de Samsung + delta OIZK2; build del módulo en macOS con NDK clang 21; reconstrucción de CRCs MODVERSIONS desde `kernel.elf`; verificación de IDs CFI; `mod_kdp_root` produjo `uid=0` con caps completas mediante `prepare_ro_creds` + `kdp_assign_pgd` + sync DEFEX |
| 9 | Shell root + prueba Enforcing | Shell root efímera funciona en Permissive; Enforcing mata stdio/operaciones porque el SID de la cred root es `u:r:kernel:s0` y los fds heredados son de `u:r:shell:s0`; se revirtió a Permissive |
| 10 | Enforcing con fds/PTY nuevos | Fds nuevos abiertos tras el cambio de cred permiten I/O, `/proc`, `/sysfs`, builtins y tráfico PTY en Enforcing, pero exec de binarios del sistema falla (rc 127), crear archivos en `/data/local/tmp` da `EACCES` y `echo 0 > enforce` da `EACCES`; la ruta kworker/usermode-helper no es viable |
| 11 | Auto-trigger en boot | Shizuku-Next arranca en boot con wireless debugging (no hay agente FOTA de Samsung en el dispositivo); la app `BootRoot` arranca por `BOOT_COMPLETED` → foreground service → shell de Shizuku → `auto_root_cmd.sh`; primer auto-root exitoso en ~54 s; corregidos timeouts de evdev, vida del broadcast y crashes de `system_server` por instalación incremental en Android 16 |
| 12 | Pulido y rollback del auto-root | Añadidos toggle (`auto_root_enabled`), UI de estado/log, Run now y `uninstall_all.sh` idempotente; verificados toggle OFF+reinicio (sin cadena), Run now y toggle ON+reinicio; desinstalación destructiva completa pendiente de confirmación del propietario |
| 13 | UI Material 3 Expressive | Migración de BootRoot a Gradle 8.14/AGP 8.11.1 con Material 1.14.0, `Theme.Material3Expressive.DynamicColors`, loading indicator, Snackbars, animaciones spring, diálogo de log con Copy y color dinámico; pruebas repetidas y capturas de UI |
| 14 | Writeup público y sanitización | Repo público sanitizado (`uhidroot-public`), README, paper técnico, timeline, posts, divulgación responsable, licencias y `sanitize_check.sh`; traducción al español, título y metadatos descubribles |
| 15 | `su` funcional y Root Checker | Daemon `su` integrado en `poc_capmod --su-daemon` (fork del hijo root, socket `/data/local/tmp/su.sock`), cliente `su` con stdout/stderr separados, `su_setup.sh` con copia sombra de `/system/bin` y bind mounts con labels SELinux preservados; Root Checker Basic y Basic Root Checker PASS |
| 16 | Cierre: uninstall y repo público | `uninstall_all.sh` actualizado con la limpieza de Sesión 15 (sintaxis `sh -n`, sin ejecución destructiva); repo público actualizado con fuentes, docs, logs sanitizados y sanitizer limpio |
| 17 | Automatización PC | `pc-root-tool/root.py` (Python 3.8+, stdlib) con `run`, `doctor`, `cleanup`, `--dry-run`, `--force`; payloads consolidados y sanitizados; prueba desde reboot limpio con pasos 1–7 OK, ambos checkers PASS y `ROOT OK` en ~31 s |
| 18 | UI de escritorio | GUI CustomTkinter + PyInstaller (`pc-root-tool/gui/`), bundle macOS x86_64 de 52 MB con firma ad-hoc y `adb-macos` incluido; StatusCard, ADB auto/sistema/del bundle, Doctor, Cleanup, Uninstall con doble confirmación, barra de 7 pasos, log con Copy/Save y About; probada en SM-G990U3 limpio, cierre limpio del hijo y apertura con doble clic |

## Hitos clave en detalle

### Sesión 4 — Port del leak

El primer PoC, basado en 6.12, esperaba `uhid + 88 + 4*idx` y un slide
alineado a 2 MB. En 5.4 el layout de `uhid_device` cambia
(`input2.data` en `uhid+0x46`, `input_buf` en `uhid+0x40`), así que el mismo
cálculo es `uhid + 72 + 4*idx`. `waitq.head.next` está en `uhid+0x1168`;
`worker.func` está en `uhid+0x23f8`. El valor real almacenado en
`worker.func` es el thunk CFI `uhid_device_add_worker.cfi_jt`; calcular el
slide contra el thunk lo deja alineado a 4 KB en lugar de 2 MB. Primer
leak: `worker.func = 0xffffffc01181bc94`, `slide = 0x58000`.

### Sesión 5 — Port de la escritura

La escritura UAF de 99491 se portó con offsets 5.4 de `input_dev`:
`num_vals=1512`, `max_vals=1516`, `vals=1520` (8 bytes menos que la
referencia 5.15). El objetivo inicial `selinux_state+1` no afectaba a
`getenforce`; el desensamblado mostró que el build de Samsung consulta el
global `selinux_enforcing` en `0xffffffc013449414 + slide`. Una escritura
en esa dirección cambió `getenforce` de `Enforcing` a `Permissive` sin
panic.

### Sesión 6-bis — Descubrimiento de KDP y frontera del panic

Tracefs mostraba asignaciones de `prepare_creds`, pero escribir `+0x10` en
el candidato no cambiaba `geteuid()`. El desensamblado reveló que
`commit_creds`, `copy_creds` y `override_creds` pasan por
`prepare_ro_creds` cuando KDP está activo e instalan una credencial
read-only. Un intento de parchear uid/euid mediante `execve` con doble
lease terminó en un reinicio completo del dispositivo; consistente con la
investigación de S24U, el chequeo de identidad de EL2 rechaza
transiciones uid>1000 → 0. El experimento se detuvo y no se reintentó.

### Sesión 7 — Pivote capability-only

Mantener uid/gid/euid/egid en 2000 y parchear solo las palabras de
capabilities en `bprm->cred` (tres palabras fijas solapadas en
`+0x36/+0x3a/+0x3e`) dio `CapEff=0x0005000e0005000e`, `CapBnd=0x0e`,
incluyendo `CAP_SYS_MODULE`. El stall usó `ptrace(PTRACE_O_TRACEEXIT)` en
`de_thread()` en lugar de leases. El hijo sobrevivió a KDP/EL2 sin panic.

### Sesión 8 — Módulo KDP mínimo

El árbol completo 5.4.289 de Samsung más el delta OIZK2 se compiló en
macOS con NDK clang 21. Los CRCs de `Module.symvers` se reconstruyeron
desde `__kcrctab` de `kernel.elf`, y los IDs de tipo CFI para `FivE` y
`work_func_t` coincidieron con el kernel del dispositivo. `mod_test` cargó
solo después de poner SELinux Permissive. `mod_kdp_root` ejecutó
`prepare_creds` en un kworker root, llamó a
`prepare_ro_creds(rw, 0, target)`, instaló la cred RO en `task+0x800/0x808`,
llamó a `kdp_assign_pgd(target)` y sincronizó DEFEX con
`get_task_creds`/`set_task_creds(target, 1,1,1, flags)`. El hijo llegó a
`uid=0` con todas las capabilities y salió limpiamente.

### Sesiones 9–10 — Límites de Enforcing

En Enforcing, el SID SELinux de la credencial root es `u:r:kernel:s0`
mientras que los descriptores heredados fueron abiertos por
`u:r:shell:s0`; se deniega el uso de fds y la shell sale. Descriptores
nuevos abiertos tras el cambio de cred, lecturas de `/proc` y `/sysfs`,
builtins y E/S por PTY funcionan en Enforcing, pero `exec` de binarios de
`/system/bin` falla con rc 127, crear archivos en `/data/local/tmp` da
`EACCES` y escribir `/sys/fs/selinux/enforce` da `EACCES`. Una shell por
kworker/usermode-helper tendría el mismo SID y además está bloqueada por
`CONFIG_STATIC_USERMODEHELPER` apuntando a una ruta inexistente.

### Sesión 11 — Auto-trigger en boot

El dispositivo no tiene `com.sdet.fotaagent`, así que Shizuku-Next no puede
usar la ruta de system UID de Samsung. La ruta de arranque con wireless
debugging de Shizuku-Next funciona con autorización guardada y watchdog.
`BootRoot` recibe `BOOT_COMPLETED`, inicia un foreground service
`specialUse` para sobrevivir al timeout del broadcast, espera a Shizuku y
ejecuta `/data/local/tmp/auto_root_cmd.sh`. El primer boot completo terminó
en `uid=0`, `Permissive` y `AUTO_ROOT_DONE` unos 54 segundos después del
arranque. Se registraron dos hallazgos específicos del dispositivo: la
instalación incremental de APK rompía `system_server` (usar
`--no-incremental`) y las sondas evdev del arranque necesitaban un timeout
de 9 segundos con reintentos.

### Sesión 12 — Toggle, log y desinstalación

BootRoot añadió un switch persistente `auto_root_enabled` en
SharedPreferences, visualización de estado/resultado, Run now, View log y
Uninstall everything. Las pruebas pasaron: OFF + reinicio omitió la cadena
(Enforcing, sin módulo, sin log); Run now desde un estado limpio produjo
uid=0 con indicador de carga; ON + reinicio re-ejecutó el auto-root.
`scripts/uninstall_all.sh` es idempotente y válido sintácticamente, pero la
desinstalación destructiva completa quedó para una decisión explícita del
propietario.

### Sesión 13 — Material 3 Expressive

El build manual con aapt2/javac se reemplazó por un proyecto Gradle 8.14 /
AGP 8.11.1 con Material Components 1.14.0, AppCompat 1.7.1 y core 1.16.0.
La UI usa `Theme.Material3Expressive.DynamicColors.DayNight.NoActionBar`,
un MaterialToolbar centrado, tarjeta de estado, MaterialSwitch, botones
pill, LoadingIndicator M3 Expressive, Snackbars, un diálogo de log con
scroll y Copy, y animaciones spring. Las pruebas se repitieron con éxito,
incluido un auto-root final en boot (unos 52 s) y el cambio de color
dinámico de azul/lavanda a naranja/dorado tras refrescar la paleta de
Samsung y recrear la Activity. En la Sesión 14 se preparó el README, el
disclaimer, los análisis sanitizados y el writeup público; después se
tradujo la documentación al español y se añadieron título y palabras clave
para visibilidad.
