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
  (~50–65 s), con el bootloader todavía bloqueado, Knox en `0x0` y sin
  cambios en `/system`.
- Límites importantes: SELinux debe quedar en Permissive, el proceso root
  tiene `u:r:kernel:s0` (Enforcing bloquea exec y rutas de datos) y no hay
  daemon `su` persistente. Es un root efímero en memoria con
  auto-restauración, no un root persistente clásico.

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

**Qué NO funciona / limitaciones (léelo antes de preguntar):**

- No hay shell root en Enforcing: la cred KDP es `u:r:kernel:s0`; los fds
  heredados de `u:r:shell:s0` son denegados, el exec de `/system/bin` falla
  (rc 127) y crear archivos en `/data/local/tmp` devuelve EACCES en
  Enforcing. Revertir `enforce` desde la shell root tampoco funciona. La
  cadena deja SELinux en Permissive.
- Sin gestor tipo KernelSU ni `su` persistente; el módulo vive solo en
  memoria y se recarga en cada arranque.
- Específico de SM-G990U3 `G990U3UESOIZK2` / kernel 5.4.289-qgki. Los
  offsets, CRCs, IDs CFI, direcciones KDP y vermagic dependen del build.
- Depende de CVE públicos; una futura actualización de Samsung con los
  fixes de Wacom la rompe. El reclaim de 8 bytes es probabilístico; los
  reintentos ayudan pero un mal reclaim todavía puede provocar panic.
- El script de desinstalación completo (`scripts/uninstall_all.sh`) está
  validado sintácticamente y documentado, pero la ejecución destructiva
  final quedó para una decisión del propietario; no lo trates como
  probado en batalla.

**Capturas:**

- Antes del color dinámico (Material 3 Expressive, azul/lavanda):
  `images/s13_ui_main.png`
- Run now en progreso con loading indicator expresivo + snackbar:
  `images/s13_ui_running.png`
- Diálogo de log con uid=0 / AUTO_ROOT_DONE: `images/s13_ui_log_dialog.png`
- UI final tras cambiar la paleta de color de Samsung (naranja/dorado):
  `images/s13_ui_final_palette.png`

**Repo:** `https://github.com/Cast131/uhidroot`

El repo tiene el writeup completo (`docs/writeup.md`), notas y logs
sanitizados, el código de leak/write/capmod/módulo/app BootRoot y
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
