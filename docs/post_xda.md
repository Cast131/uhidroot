# Borrador de post para XDA

## [Investigación] Root en memoria y auto-root en Galaxy S21 FE 5G (SM-G990U3) — One UI 8 / Android 16 / kernel 5.4

### Resumen rápido (TL;DR)

- Porté dos vulnerabilidades públicas de Wacom HID — CVE-2026-98499 (OOB
  read) y CVE-2026-99491 (UAF write) — al kernel Linux 5.4.289-qgki del
  SM-G990U3.
- Usé un parche capability-only de `bprm->cred` para sobrevivir a Samsung
  KDP/EL2 y después un módulo externo mínimo (`prepare_ro_creds` +
  `kdp_assign_pgd` + sync DEFEX) para obtener un proceso real `uid=0` con
  todas las capabilities.
- Automatización en boot: Shizuku-Next arranca mediante wireless debugging
  y una app pequeña `BootRoot` dispara la cadena desde `BOOT_COMPLETED`,
  produciendo un root fresco en memoria y un `su` funcional (~60–90 s).
- **Root Checker Basic confirma root**: Root Checker Basic (joeykrim) y
  Basic Root Checker (iboalali) detectan root vía `/system/bin/su` montado
  con bind mount y un daemon mínimo en memoria.
- **Ejecutable desde PC con un comando**: `root.py` (Python 3.8+, solo
  stdlib) automatiza toda la cadena por ADB, con preflight, verificación
  por paso, `doctor`, `--dry-run` y `cleanup`; probado en dispositivo
  limpio con `ROOT OK` y ambos checkers PASS.
- **GUI de escritorio incluida**: `src/pc-root-tool/gui/` (CustomTkinter +
  PyInstaller) con estado del dispositivo, ADB auto/sistema/del bundle,
  Doctor, Cleanup, Uninstall con doble confirmación, barra de 7 pasos, log
  con Copy/Save y About; bundle macOS x86_64 de 52 MB probado con doble clic
  (firma ad-hoc; el `.app` no se commitea).
- El bootloader sigue bloqueado, Knox lee `0x0` y `/system`/particiones no
  se modifican. **Esto no es un root persistente ni un gestor tipo
  Magisk/KernelSU.** SELinux debe quedar en Permissive, la credencial root
  tiene dominio `u:r:kernel:s0` (Enforcing bloquea binarios del sistema y
  `/data/local/tmp`), y el daemon `su` es efímero, sin allowlist y con `su`
  interactivo sin estado persistente. Lee las limitaciones antes de
  emocionarte.

### Antecedentes

El SM-G990U3 en el build `G990U3UESOIZK2` (nivel de parche reportado
2026-11-05) corre Android 16 / One UI 8 sobre kernel 5.4.289-qgki. El
bootloader está bloqueado y el agente FOTA de Samsung
(`com.sdet.fotaagent`) no viene en este modelo. La mayoría del trabajo
moderno de root para Samsung apunta a kernels 5.10+ o 6.x, y KernelSU no
tiene build 5.4 para este dispositivo.

El punto de partida fueron dos bugs públicos de Wacom HID alcanzables
desde el usuario `shell` a través de `/dev/uhid`: un leak OOB read-only
(CVE-2026-98499) y una use-after-free del `input_dev` hermano que produce
una escritura restringida de 8 bytes (CVE-2026-99491). Ambos son públicos
en NVD con fixes upstream del kernel, y el autor upstream publicó PoCs
para 6.12/5.15. Este proyecto los porta a 5.4 y cubre la última brecha:
la protección de credenciales KDP en EL2 de Samsung.

### Resumen de la cadena

1. **Leak KASLR/heap (`poc_leak_5.4`)**: OOB read de Wacom; los offsets
   5.4 son `uhid + 72 + 4*idx`, con los índices 2284/2285 filtrando el
   thunk CFI de `uhid_device_add_worker` (`0xffffffc0117c3c94` en tiempo
   de enlace). El slide se calcula contra el thunk y queda alineado a 4 KB.
2. **Escritura de 8 bytes (`poc_write_5.4`)**: UAF de Wacom + reclaim de
   skb + falso `input_dev`; el reporte MUTE del pad escribe la palabra de
   switch `05 00 0e 00 00 00 00 00` u ocho ceros vía SYN. En este build de
   Samsung el objetivo útil es el global `selinux_enforcing`
   (`0xffffffc013449414 + slide`), no `selinux_state+1`. Esto pone SELinux
   en Permissive.
3. **Pivote capability-only (`poc_capmod`)**: detiene `execve` en
   `de_thread()` con `ptrace`, parchea solo las palabras de capabilities de
   `bprm->cred` (uid/euid siguen en 2000) y obtiene
   `CapEff=0x0005000e0005000e` y `CAP_SYS_MODULE`. Los parches de
   credenciales que cambian la identidad son rechazados por el
   `uid_checking` de KDP en EL2 y pueden provocar panic.
4. **Módulo KDP mínimo (`mod_kdp_root`)**: cargado con `finit_module` en
   la ventana Permissive. Un kworker root llama `prepare_creds()` →
   `prepare_ro_creds(rw, 0, target)` → instala la cred RO en
   `task+0x800/0x808` → `kdp_assign_pgd(target)` → sync DEFEX vía
   `get_task_creds`/`set_task_creds(target, 1,1,1, flags)`. Resultado:
   `uid=0`, capabilities completas de 5.4, sin panic.
5. **Automatización en boot**: Shizuku-Next (`moe.shizuku.privileged.api`,
   v14.0.46-next) con start-on-boot por wireless debugging, autorización
   guardada y watchdog. `BootRoot` (`dev.local.bootroot`) recibe
   `BOOT_COMPLETED`, inicia un foreground service `specialUse`, espera al
   binder de Shizuku y ejecuta `/data/local/tmp/auto_root_cmd.sh` vía
   `Shizuku.newProcess`. El script espera a que se estabilice la carga del
   boot, cambia SELinux con reintentos y carga el módulo.
6. **`su` funcional (Sesión 15)**: el hijo root de `poc_capmod` hace `fork`
   de un daemon mínimo (`--su-daemon`; evita DEFEX), escucha en
   `/data/local/tmp/su.sock` y ejecuta comandos; el cliente
   `/data/local/tmp/su` devuelve stdout/stderr separados y sale tras `exec`.
   `su_setup.sh` copia `/system/bin` a `/data/local/tmp/.su_bin_shadow`,
   preserva los contextos SELinux y hace bind mount sobre `/system/bin` para
   exponer `/system/bin/su` sin tocar `/system`; también monta
   `/data/local/{xbin,bin,sbin}/su`. Root Checker Basic (joeykrim) y Basic
   Root Checker (iboalali) confirman root.
7. **Automatización PC (Sesión 17)**: `src/pc-root-tool/root.py` ejecuta los
   pasos anteriores por ADB desde el PC (`python3 root.py --serial <id>
   --verbose`), con comprobación de fingerprint/parche/estado limpio, push
   de payloads verificado por SHA-256 (con 2 intentos y espera de
   reconexión), timeouts (30 s/60 s), log, `doctor`, `--dry-run`, `cleanup`
   y verificación opcional de Root Checker por UI. Probado desde reboot
   limpio (Enforcing, sin módulo/su): pasos 1–7 OK, `ROOT OK`, exit 0.
8. **GUI de escritorio (Sesión 18)**: `pc-root-tool/gui/` envuelve
   `root.py` como subproceso (sin reescribirlo) con CustomTkinter; en el
   bundle PyInstaller usa `--root-cli` + `runpy.run_path`. StatusCard con
   serial redactado, selector de `adb`, confirmaciones, barra de 7 pasos,
   log con colores/Copy/Save y cierre limpio del grupo de procesos. Probada
   en SM-G990U3 limpio (idle, Doctor, pasos 1–7 con ambos checkers PASS,
   Cleanup verificado, About, cierre durante operación sin huérfanos);
   bundle macOS x86_64 de 52 MB con `adb-macos` incluido, abierto con doble
   clic.

Notas de build: el módulo 5.4 se compiló en macOS con NDK clang 21 contra
el árbol fuente 5.4.289 de Samsung + delta OIZK2, con vermagic exacto
`5.4.289-qgki-32192773-abG990U3UESOIZK2 SMP preempt mod_unload modversions
aarch64`, CRCs de MODVERSIONS reconstruidos desde `__kcrctab` de
`kernel.elf`, IDs de tipo CFI verificados contra el kernel del dispositivo,
modo global de stack-protector igualado y wrappers no-sanitize para las
funciones KDP que no tienen thunks CFI.

### Tabla de estado

| Elemento | Resultado |
|---|---|
| Dispositivo | SM-G990U3 (Galaxy S21 FE 5G, `r9q`) |
| SO / kernel | Android 16 / One UI 8; 5.4.289-qgki-32192773-abG990U3UESOIZK2 |
| Build / parche | `G990U3UESOIZK2`, parche reportado 2026-11-05 |
| Root | Proceso efímero `uid=0`, capabilities completas de 5.4, `su` funcional |
| Root Checker | PASS — Root Checker Basic (joeykrim) + Basic Root Checker (iboalali) |
| Auto-root | Sí — ~60–90 s después del arranque (incluye ~26–33 s de copia sombra) |
| Bootloader | Bloqueado |
| Knox warranty bit | `0x0` (sin cambios) |
| `/system` / particiones | Sin modificar |
| SELinux | Permissive tras la ejecución (necesario para cargar el módulo) |
| `su` | Funcional en `/system/bin/su` (daemon efímero en memoria, sin allowlist) |
| Automatización PC | PASS — `src/pc-root-tool/root.py` desde reboot limpio (`ROOT OK`) |
| GUI de escritorio | PASS — CustomTkinter + PyInstaller; bundle macOS x86_64 52 MB (firma ad-hoc), probada con dispositivo real |
| Desinstalación | `scripts/uninstall_all.sh` (idempotente; ejecución destructiva completa pendiente de decisión del propietario) |

### Capturas

El gestor BootRoot es una app Material 3 Expressive (Gradle 8.14, Material
Components 1.14.0, color dinámico oscuro):

| | |
|---|---|
| ![UI principal de BootRoot](images/s13_ui_main.png) | ![Run now en progreso](images/s13_ui_running.png) |
| ![Diálogo de log](images/s13_ui_log_dialog.png) | ![Paleta de color dinámico tras el cambio](images/s13_ui_final_palette.png) |

GUI de escritorio (Sesión 18):

| | |
|---|---|
| ![GUI idle](../src/pc-root-tool/gui/assets/screenshots/idle.png) | ![GUI running](../src/pc-root-tool/gui/assets/screenshots/running.png) |
| ![GUI success](../src/pc-root-tool/gui/assets/screenshots/success.png) | ![GUI error](../src/pc-root-tool/gui/assets/screenshots/error.png) |

![GUI about](../src/pc-root-tool/gui/assets/screenshots/about.png)

### Repositorio

`https://github.com/Cast131/uhidroot`

Contenido:

- `docs/writeup.md` — paper técnico completo con offsets, mitigaciones,
  pasos de build y límites.
- `docs/timeline.md` — las 13 sesiones de investigación en breve.
- `docs/analysis/` — notas sanitizadas y logs crudos sanitizados
  seleccionados.
- `src/poc_leak_5.4`, `src/poc_write_5.4`, `src/poc_capmod`,
  `src/mod_kdp_root`, `src/bootroot`, `src/session15` (daemon `su`, cliente,
  `su_setup.sh`, `auto_root_cmd.sh` y notas de protocolo/permisos) y
  `src/pc-root-tool` (`root.py`, payloads consolidados, README y `gui/` con
  la UI de escritorio, assets y capturas; el bundle `.app` no se incluye).
- `scripts/uninstall_all.sh` y `scripts/sanitize_check.sh`.
- `docs/responsible_disclosure.md` — estado de CVE, commits de fix y
  evaluación de divulgación.

No se redistribuye firmware, `kernel.elf`, código fuente de Samsung, APK,
keystore ni logs sin sanitizar. Las únicas excepciones binarias son los
payloads precompilados y sanitizados de `src/pc-root-tool/payloads/` y el
`adb-macos` universal de la GUI.

### Limitaciones (importante)

- **Sin shell root en Enforcing.** La credencial KDP tiene dominio
  `u:r:kernel:s0`. En Enforcing, los fds heredados de `u:r:shell:s0` son
  denegados, ejecutar binarios de `/system/bin` falla (rc 127), crear
  archivos en `/data/local/tmp` devuelve EACCES y revertir `enforce` desde
  la shell root obtiene EACCES. La cadena deja el dispositivo en
  Permissive. Un dominio SELinux propio de `su`/`ksu` es trabajo futuro,
  no parte de este release.
- **Build específico.** Offsets, CRCs, IDs CFI, vermagic y direcciones KDP
  están atados a SM-G990U3 `G990U3UESOIZK2`. Otros builds requieren
  re-derivación desde su propio firmware/imagen de kernel.
- **Dependencia de CVE públicos.** Ambos CVE son públicos y están
  corregidos upstream; este build no tiene los fixes. Una actualización de
  Samsung con los parches de Wacom romperá la cadena.
- **Probabilidad.** El reclaim de 99491 puede fallar; un mal reclaim puede
  provocar panic. Los reintentos en boot y los timeouts evdev de 9 segundos
  reducen la tasa de fallo.
- **Daemon `su` sin allowlist.** Acepta cualquier cliente local que conecte
  a `/data/local/tmp/su.sock` (0666); solo registra uid/pid/comando en
  `su.log`. No hay UI de permisos ni allowlist por paquete; con Permissive
  cualquier app local con acceso puede ejecutar comandos root.
- **`su` interactivo sin estado persistente.** Cada línea se ejecuta en un
  `/system/bin/sh -c` nuevo; `cd` y variables no persisten. Basta para Root
  Checker, no es una shell interactiva completa.
- **Copia sombra y tiempo de boot.** Exponer `/system/bin/su` sin tocar
  `/system` implica copiar `/system/bin` (~64 MB) a
  `/data/local/tmp/.su_bin_shadow`, preservar labels y hacer bind mount;
  añade ~26–33 s (~60–90 s total desde boot). `/system/xbin/su`, `/sbin/su`,
  `/su/bin/su` y `/magisk/.core/bin/su` no existen en este layout Android 16
  y no se crean.
- **Sin persistencia.** Los módulos de kernel, el daemon `su` y los bind
  mounts viven en memoria y desaparecen al reiniciar; la app de boot
  re-ejecuta la cadena y `su_setup.sh`.
- **Script de desinstalación** actualizado con la limpieza de Sesión 15
  (daemon, bind mounts, copia sombra, `su`) y validado con `sh -n`, pero no
  probado como ejecución destructiva completa en el build final.
- **Automatización PC** requiere un dispositivo limpio (Enforcing, sin
  módulo/daemon/su), depuración USB y pantalla desbloqueada; si ya hay root
  activo el preflight se detiene salvo `--force`. La verificación por UI de
  Root Checker es best-effort (versión/idioma/resolución); `cleanup` no
  desinstala BootRoot/Shizuku y el reboot es necesario para limpiar
  módulo/credenciales/Permissive.
- **GUI de escritorio** requiere Python 3.12+/Tk 8.6+ en macOS para
  desarrollo (el Tk 8.5 del sistema no renderiza CustomTkinter); el bundle
  probado es macOS x86_64 con firma ad-hoc (sin notarizar) y no se
  commitea. **Cleanup borra los payloads de `/data/local/tmp`**: tras
  Cleanup + reboot el auto-root de BootRoot no correrá hasta volver a
  ejecutar `root.py`/la GUI. “Uninstall everything” tiene doble
  confirmación, pero no se probó destructivamente. Apple Silicon,
  Windows y Linux no se probaron.

### Créditos

- woshigenm por la investigación pública de CVE-2026-98499 y
  CVE-2026-99491 y los PoCs upstream.
- KernelSU y Root-My-Galaxy-Payloads por el patrón Samsung
  KDP/RKP/DEFEX; S24U-99491-RootTimer por el hallazgo capability-only;
  ghostlock-a17 por el análisis de usermode-helper; RikkaApps y
  rushiranpise por Shizuku/Shizuku-Next.

### Aviso legal

Esta es investigación para **tu propio dispositivo** únicamente. Ejecutar
exploits de kernel y cargar módulos puede bloquear tu teléfono, anular
garantías, reducir la seguridad o activar banderas de Knox/garantía; los
autores no asumen responsabilidad. No está afiliado a Samsung, Google ni a
ningún proyecto upstream. Lee el [DISCLAIMER.md](../DISCLAIMER.md) completo
y verifica las leyes locales antes de usar.
