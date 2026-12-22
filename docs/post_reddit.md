# Borrador de post para Reddit

**Título:** Root en memoria y auto-root en Galaxy S21 FE 5G (SM-G990U3) con
Android 16 y bootloader bloqueado: 2 CVE + bypass de KDP

**TL;DR (3–4 líneas):**

- Porté CVE-2026-98499 (OOB read de Wacom) y CVE-2026-99491 (UAF write de
  Wacom) al kernel Linux 5.4.289-qgki del SM-G990U3.
- Un parche capability-only de `bprm->cred` obtiene `CAP_SYS_MODULE` y
  sobrevive a Samsung KDP; un módulo externo mínimo usa `prepare_ro_creds`
  + `kdp_assign_pgd` + sync DEFEX para instalar una credencial KDP real con
  `uid=0`.
- Una app pequeña + Shizuku-Next re-ejecuta la cadena en cada arranque
  (~60–90 s con el `su` funcional), con el bootloader todavía bloqueado,
  Knox en `0x0` y sin cambios en `/system`.
- **Root Checker Basic confirma root**: un daemon `su` mínimo en memoria y
  bind mounts con labels SELinux preservados exponen `/system/bin/su`;
  **Root Checker Basic (joeykrim) y Basic Root Checker (iboalali) dan PASS**.
- **Ahora se ejecuta desde PC con un comando**:
  `python3 src/pc-root-tool/root.py --serial <id> --verbose` automatiza
  leak/write, KDP + daemon `su`, bind mounts, verificación `su -c id` y
  Root Checker; probado en dispositivo limpio con `ROOT OK` y ambos
  checkers PASS.
- **También hay GUI de escritorio**: `src/pc-root-tool/gui/` (CustomTkinter
  + PyInstaller) muestra estado del dispositivo, ADB auto/sistema/del
  bundle, Doctor, Cleanup, Uninstall con doble confirmación, barra de 7
  pasos, log con Copy/Save y About; bundle macOS de 52 MB probado con doble
  clic (firma ad-hoc, no se commitea).
- Límites importantes: SELinux debe quedar en Permissive, el proceso root
  tiene `u:r:kernel:s0` (Enforcing bloquea exec y rutas de datos), y el
  daemon `su` es efímero, sin allowlist y con `su` interactivo sin estado.
  Es un root en memoria con auto-restauración, no un root persistente
  clásico ni un gestor Magisk/KernelSU. El script PC requiere un
  dispositivo limpio, depuración USB y pantalla desbloqueada.

**Qué funciona realmente:**

- Leak de KASLR/heap desde el dominio `shell` (offsets 5.4:
  `uhid + 72 + 4*idx`; los índices 2284/2285 filtran el thunk CFI de
  `uhid_device_add_worker`).
- Escritura de 8 bytes mediante la UAF de Wacom + reclaim de skb + falso
  `input_dev`; en este build Samsung 5.4 el objetivo útil es el global
  `selinux_enforcing` (`0xffffffc013449414 + slide`), no
  `selinux_state+1`.
- Parche capability-only de credenciales: dejar uid/euid en 2000, fijar
  `CapEff=0x0005000e0005000e` / `CapBnd=0x0e`, sobrevivir a KDP/EL2.
  Cambiar uid/euid en su lugar es rechazado por el chequeo de identidad de
  EL2 y puede provocar un watchdog reset/panic (me pasó una vez y no lo
  reintenté).
- Módulo 5.4 mínimo (`mod_kdp_root`) compilado en macOS con NDK clang 21
  contra el árbol 5.4.289 de Samsung + delta OIZK2, vermagic exacto, CRCs
  de MODVERSIONS reconstruidos desde `kernel.elf` y wrappers
  no-sanitize compatibles con CFI.
- App BootRoot: `BOOT_COMPLETED` → foreground service `specialUse` →
  `Shizuku.newProcess` → `auto_root_cmd.sh`; Shizuku-Next arranca en boot
  mediante wireless debugging (el agente FOTA de Samsung no existe en este
  modelo). La UI es Material 3 Expressive con toggle, Run now, View log y
  script de desinstalación.
- `su` funcional (Sesión 15): daemon `su` integrado en `poc_capmod`
  (`--su-daemon`, `fork` del hijo root para evitar DEFEX), socket
  `/data/local/tmp/su.sock`, cliente `/data/local/tmp/su` y una copia sombra
  de `/system/bin` con contextos SELinux preservados montada con
  `mount --bind` para exponer `/system/bin/su`. **Root Checker Basic
  (joeykrim) y Basic Root Checker (iboalali) detectan root**.
- Automatización PC (Sesión 17): `pc-root-tool/root.py` (Python 3.8+, solo
  stdlib) hace todo el flujo por ADB con preflight de fingerprint/parche/
  estado limpio, payloads verificados por SHA-256, timeouts, logs,
  subcomandos `doctor` y `cleanup`, y `--dry-run`. Probado desde reboot
  limpio (Enforcing, sin módulo/su): pasos 1–7 OK, `ROOT OK`, exit 0.
- GUI de escritorio (Sesión 18): CustomTkinter + PyInstaller; la UI no
  reescribe `root.py`, lo ejecuta como subproceso (en el bundle con
  `--root-cli`/`runpy`), consume eventos por cola y cierra el grupo de
  procesos si se cierra la app. Probada en SM-G990U3 limpio: idle, Doctor,
  pasos 1–7 con ambos checkers PASS, Cleanup verificado, About y cierre
  durante operación sin huérfanos; bundle macOS x86_64 de 52 MB con
  `adb-macos` incluido, probado con doble clic.

**Qué NO funciona / limitaciones (léelo antes de preguntar):**

- No hay shell root en Enforcing: la cred KDP es `u:r:kernel:s0`; los fds
  heredados de `u:r:shell:s0` son denegados, el exec de `/system/bin` falla
  (rc 127) y crear archivos en `/data/local/tmp` devuelve EACCES en
  Enforcing. Revertir `enforce` desde la shell root tampoco funciona. La
  cadena deja SELinux en Permissive.
- Sin gestor tipo KernelSU/Magisk; hay un daemon `su` mínimo en memoria pero
  **acepta cualquier cliente local** (socket 0666, solo registra uid/pid/comando;
  sin allowlist), `su` interactivo ejecuta cada línea en un `/system/bin/sh -c` nuevo
  (sin `cd`/variables persistentes) y la copia sombra de 64 MB añade ~26–33 s
  al arranque (~60–90 s total). El módulo, daemon y mounts se recrean en cada
  boot. `/system/xbin/su` y `/sbin/su` no existen en este layout y no se crean.
- Específico de SM-G990U3 `G990U3UESOIZK2` / kernel 5.4.289-qgki. Los
  offsets, CRCs, IDs CFI, direcciones KDP y vermagic dependen del build.
- Depende de CVE públicos; una futura actualización de Samsung con los
  fixes de Wacom la rompe. El reclaim de 8 bytes es probabilístico; los
  reintentos ayudan pero un mal reclaim todavía puede provocar panic.
- El script de desinstalación completo (`scripts/uninstall_all.sh`) ya
  incluye la limpieza del daemon `su`, bind mounts, copia sombra y `su`,
  está validado con `sh -n`, pero la ejecución destructiva final quedó para
  una decisión del propietario; no lo trates como probado en batalla.
- GUI: en macOS necesita Python 3.12+/Tk 8.6+ para desarrollo (el Tk 8.5
  del sistema no renderiza CustomTkinter); el bundle probado es macOS
  x86_64 con firma ad-hoc (sin notarizar). **Cleanup borra los payloads de
  `/data/local/tmp`**: tras Cleanup + reboot el auto-root de BootRoot no
  correrá hasta volver a ejecutar `root.py`/la GUI. “Uninstall everything”
  tiene doble confirmación pero no se probó destructivamente.

**Capturas:**

- Antes del color dinámico (Material 3 Expressive, azul/lavanda):
  `images/s13_ui_main.png`
- Run now en progreso con loading indicator expresivo + snackbar:
  `images/s13_ui_running.png`
- Diálogo de log con uid=0 / AUTO_ROOT_DONE: `images/s13_ui_log_dialog.png`
- UI final tras cambiar la paleta de color de Samsung (naranja/dorado):
  `images/s13_ui_final_palette.png`
- GUI de escritorio (Sesión 18): idle/running/success/error/about en
  `src/pc-root-tool/gui/assets/screenshots/` (`idle.png`, `running.png`,
  `success.png`, `error.png`, `about.png`).

**Repo:** `https://github.com/Cast131/uhidroot`

El repo tiene el writeup completo (`docs/writeup.md`), notas y logs
sanitizados, el código de leak/write/capmod/módulo/app BootRoot, `su`
funcional en `src/session15/`, el script PC `src/pc-root-tool/root.py` con
payloads consolidados, la GUI de escritorio en `src/pc-root-tool/gui/` (sin
el bundle `.app`), el `uninstall_all.sh` actualizado y
`docs/responsible_disclosure.md`. Ambos CVE ya son públicos con entradas
en NVD y commits de fix del kernel; no se incluye ningún 0-day no
divulgado.

**Puntos para discusión:**

1. Ruta práctica a un dominio root en Enforcing (`u:r:ksu:s0` o una
   política mínima) sobre KDP 5.4: ¿basta un módulo task-scoped pequeño +
   política SELinux, o hace falta una integración estilo KernelSU?
2. Mejor grooming del allocator para la UAF de Wacom y reducir el riesgo
   de panic durante la carga del arranque.
3. Reconstrucción portable de CRCs MODVERSIONS/IDs CFI de 5.4 desde el
   `kernel.elf` de vendor para otros builds Samsung 5.4.
4. Si Samsung considera la secuencia de carga del módulo KDP un hueco de
   hardening que merezca atención independientemente de los CVE públicos
   de HID.

**Aviso legal:** Solo para tu propio dispositivo e investigación autorizada.
La explotación de kernel y la carga de módulos pueden bloquear
dispositivos, anular garantías o dejarlos menos seguros. No está afiliado
a Samsung ni a los autores upstream. Consulta [DISCLAIMER.md](../DISCLAIMER.md).
