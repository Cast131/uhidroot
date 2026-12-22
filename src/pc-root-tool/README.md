# pc-root-tool — automatización de la cadena de root por ADB

Script de PC (Python 3.8+, solo biblioteca estándar) que ejecuta la cadena
completa de root de Sesiones 1–15 sobre un SM-G990U3 (`G990U3UESOIZK2`,
kernel 5.4.289-qgki, parche 2026-11-05) partiendo de un dispositivo recién
reiniciado en `Enforcing`, sin módulos, sin daemon `su` y sin bind mounts.

## Requisitos

- Python 3.8+ (sin dependencias externas; solo `subprocess`, `os`, `sys`,
  `time`, `argparse`, `re`, etc.).
- `adb` en `PATH` o ruta explícita con `--adb-path /ruta/a/adb`.
- Dispositivo con **depuración USB activada** y pantalla desbloqueada.
- Dispositivo en estado limpio: `getenforce` = `Enforcing`, sin
  `mod_kdp_root` en `/proc/modules`, sin `/system/bin/su` montado, sin
  daemon `su` activo. Si BootRoot tiene el auto-root en boot activado,
  apágalo antes de reiniciar para la prueba limpia (o reinicia y ejecuta
  el script antes de que se dispare el auto-root; se recomienda apagar el
  toggle).
- **No** funciona en un dispositivo con CVE-2026-98499/CVE-2026-99491
  parcheados ni en otro build distinto (el script comprueba fingerprint y
  parche; `--force` permite saltar el aviso, pero la cadena fallará).

## Uso

```bash
# Ejecución normal (con un solo dispositivo conectado; ver abajo multi-dispositivo)
python3 root.py --serial <id> --verbose

# Ruta explícita de adb si no está en PATH
python3 root.py --serial <id> --adb-path /ruta/a/adb --verbose

# Ver los comandos sin ejecutar nada
python3 root.py --serial <id> --dry-run

# Diagnóstico sin ejecutar la cadena
python3 root.py doctor --serial <id>

# Deshacer la parte de la cadena ejecutada desde PC (sin tocar BootRoot/Shizuku)
python3 root.py cleanup --serial <id> --dry-run   # primero en seco
python3 root.py cleanup --serial <id>
# o alias equivalente:
python3 root.py --cleanup --serial <id>

# Omitir los Root Checker (verificación manual)
python3 root.py --serial <id> --skip-verify-checker

# Forzar si el fingerprint/parche no coincide o el estado no es limpio
python3 root.py --serial <id> --force
```

Si no se pasa `--serial`, el script autodetecta el dispositivo si hay uno
solo en estado `device`. Si hay varios dispositivos `device` y exactamente
uno es USB, selecciona el USB; si hay ambigüedad, se detiene y pide
`--serial <id>`.

## Qué hace cada paso

1. **Step 1 — Checking device**: lee `ro.build.fingerprint` (debe contener
   `G990U3UESOIZK2`) y `ro.build.version.security_patch` (debe ser
   `2026-11-05`); si no coincide pregunta si continuar (`--force` lo salta).
   Comprueba estado limpio (`Enforcing`, sin `mod_kdp_root`, sin
   `/system/bin/su`).
2. **Step 2 — Pushing payloads**: copia a `/data/local/tmp/` los 7 payloads
   (`poc_leak_5.4`, `poc_write_5.4`, `poc_capmod` con `--su-daemon`,
   `mod_kdp_root.ko`, `su`, `su_setup.sh`, `auto_root_cmd.sh`), hace
   `chmod 755` y verifica cada archivo por SHA-256 (fallback a tamaño). El
   push es el único paso idempotente con hasta 2 intentos y espera de
   reconexión si el dispositivo se desconecta brevemente.
3. **Step 3 — KASLR leak + SELinux write**: ejecuta
   `./poc_write_5.4 --selinux-only --enforcing-global --spray 4096 --spread 300`.
   El slide KASLR se recalcula en runtime dentro del binario. Verifica
   `rc=0`, la línea `[+] UAF write dispatched` y que `getenforce` devuelva
   `Permissive` (el script registra `write_selinux_rc=0` y
   `enforce=Permissive`).
4. **Step 4 — Capability-only + finit_module + su daemon**: ejecuta
   `./poc_capmod --write-caps --load-kdp-root /data/local/tmp/mod_kdp_root.ko --su-daemon`
   (timeout 60 s). Verifica `finit_module(...): ret=0`, `after mod: child uid=0`,
   `su daemon: started`, la presencia de `mod_kdp_root` en `/proc/modules` y
   la creación de `/data/local/tmp/su_daemon.pid`.
5. **Step 5 — su_setup**: ejecuta como root
   `/data/local/tmp/su -c "/system/bin/sh /data/local/tmp/su_setup.sh"`
   (el daemon del paso 4 ejecuta el script root). `su_setup.sh` copia
   `/system/bin` a `/data/local/tmp/.su_bin_shadow`, preserva los contextos
   SELinux, hace bind mount sobre `/system/bin` y monta
   `/data/local/{xbin,bin,sbin}/su`. Verifica `su_setup_ok=1`,
   `bind /system/bin rc=0`, `/system/bin/su` ejecutable y el socket
   `/data/local/tmp/su.sock`.
6. **Step 6 — Verify su -c id**: ejecuta `/data/local/tmp/su -c id` y
   `/system/bin/su -c id`; exige `uid=0` en ambos y `getenforce` =
   `Permissive`.
7. **Step 7 — Root Checker apps (optional)**: si están instaladas, lanza
   Root Checker Basic (`com.joeykrim.rootcheck`) y/or Basic Root Checker
   (`com.iboalali.basicrootchecker`) mediante UI automation (`uiautomator
   dump` + `input tap`), pulsa verificar/solicitar acceso y espera el
   veredicto. Con `--skip-verify-checker` se omiten. Si no están instaladas
   se marca `SKIP`; si la UI no permite automatizar el veredicto se marca
   `WARN` sin invalidar la cadena principal (ya verificada en el paso 6).

Cada paso se detiene en el primer fallo (`FAIL`), guarda un log completo en
`pc-root-tool/logs/root_YYYYMMDD_HHMMSS.log` y muestra el estado final
(`getenforce`, módulo, PID del daemon, socket, `/system/bin/su`, mounts).
No se reintentan pasos no idempotentes (`poc_write_5.4`, `finit_module`).

## Salida y códigos

- Salida coloreada ANSI si stdout es TTY; texto plano si se redirige a pipe.
- Formato por paso en modo normal:
  `[*] Step 1: Checking device... OK` o `[*] Step 2: Pushing payloads... FAIL`.
- En `--verbose` se muestra cada comando adb y su salida.
- Al final imprime `=== SUMMARY ===`, el estado final y `ROOT OK` o
  `ROOT FAILED`.
- Exit code: `0` si todos los pasos principales están `OK` (Root Checker
  puede ser `OK`, `SKIP` o `WARN`); `1` si falla algún paso principal.

Ejemplo de resumen de una ejecución real en SM-G990U3 (2026-12-21, arranque
limpio con `Enforcing`, sin módulo ni `/system/bin/su`):

```text
=== SUMMARY ===
Step 1: Checking device                                  OK   expected device (G990U3UESOIZK2, patch 2026-11-05), SELinux=Enforcing
Step 2: Pushing payloads                                 OK   7 payloads pushed and verified
Step 3: KASLR leak + SELinux write                       OK   write_selinux_rc=0, enforce=Permissive
Step 4: Capability-only + finit_module + su daemon       OK   finit_module ret=0, child uid=0, mod_kdp_root loaded, su_daemon pid=...
Step 5: su_setup bind mounts with SELinux labels         OK   su_setup_ok=1, /system/bin/su and socket present
Step 6: Verify su -c id (uid=0)                          OK   uid=0 via /data/local/tmp/su and /system/bin/su; Permissive
Step 7: Root Checker apps                                OK   joeykrim=PASS, iboalali=PASS
Final state:
  SELinux: Permissive
  mod_kdp_root: mod_kdp_root ... Live ...
  su_daemon pid: ...
  su socket: present
  /system/bin/su: present
  bind mounts matching system/bin: 1
Log: logs/root_YYYYMMDD_HHMMSS.log
ROOT OK
```

## Payloads

`payloads/` contiene los binarios/scripts consolidados para este build:

| Archivo | Descripción |
|---|---|
| `poc_leak_5.4` | PoC de leak KASLR/heap (CVE-2026-98499, 5.4) |
| `poc_write_5.4` | Escritura UAF `selinux_enforcing` (CVE-2026-99491, 5.4) |
| `poc_capmod` | Cap-only + `finit_module` + daemon `su` (`--su-daemon`) |
| `mod_kdp_root.ko` | Módulo KDP mínimo para 5.4.289-qgki (vermagic exacto) |
| `su` | Cliente `su` del daemon (`/data/local/tmp/su.sock`) |
| `su_setup.sh` | Copia sombra de `/system/bin` con labels preservados + bind mounts |
| `auto_root_cmd.sh` | Script de auto-root (referencia; el script de PC no lo usa) |

Los ELF y el `.ko` se copiaron con `debug_info` eliminado (`llvm-strip
--strip-debug`) para no incluir rutas locales de compilación; se verificó
que no contienen PII y que el `.ko` conserva su `vermagic` exacto.

## Cómo deshacer

- `python3 root.py cleanup --serial <id> --dry-run` muestra lo que hará.
- `python3 root.py cleanup --serial <id>` intenta, usando el `su` activo
  para los pasos que requieren root:
  - desmontar `/data/local/sbin/su`, `/data/local/bin/su`,
    `/data/local/xbin/su` y `/system/bin` (con fallback `umount -l`);
  - borrar `/data/local/tmp/.su_bin_shadow`, `su`, `su_setup.sh`,
    `su_setup.log`, `su.sock`, `su_daemon.pid`, payloads de
    `/data/local/tmp/` y `/data/local/{xbin,bin,sbin}/su`;
  - intentar matar el daemon `su`.
- Tras `cleanup`, **reinicia el dispositivo**: el módulo `mod_kdp_root`, el
  daemon y las credenciales root viven en memoria y SELinux queda en
  Permissive hasta el reboot. `cleanup` no desinstala BootRoot ni
  Shizuku-Next; para una retirada completa del auto-root usa además
  `scripts/uninstall_all.sh`.
- **Importante:** `cleanup` borra los payloads de `/data/local/tmp`
  (`poc_*`, `mod_kdp_root.ko`, `su`, `su_setup.sh`, `auto_root_cmd.sh`).
  Tras Cleanup + reboot, BootRoot no podrá ejecutar el auto-root hasta que
  se vuelva a ejecutar `root.py` (o la GUI), que los empuja de nuevo.

## GUI de escritorio

`gui/` contiene una UI con CustomTkinter + PyInstaller que llama a
`root.py` como subproceso (sin reescribirlo): StatusCard, selector de ADB
(Auto/Sistema/Del bundle/Manual), Doctor, Cleanup, Uninstall everything con
doble confirmación, ▶ EJECUTAR ROOT con confirmación, barra de 7 pasos, log
con Copy/Save y About. Ver [gui/README.md](gui/README.md) para requisitos,
build (`python3 build.py --clean` → `dist/uhidroot.app`, ~52 MB, no se
commitea), capturas y limitaciones (Tk 8.6+ en macOS, firma ad-hoc,
Cleanup/payloads, etc.).

## Limitaciones

- Mismas dependencias y límites de la cadena: KASLR/KDP/DEFEX, requiere
  CVE-2026-98499 y CVE-2026-99491 sin parchear y deja SELinux en
  **Permissive**.
- Requiere **pantalla desbloqueada** y depuración USB activada. La
  automatización de Root Checker es best-effort (depende de la versión/idioma
  de la app y de la resolución); si falla se marca `WARN`/`SKIP` y se puede
  verificar manualmente.
- Diseñado para un dispositivo limpio (recién reiniciado). Si ya hay
  `mod_kdp_root` cargado o `/system/bin/su` montado, el script avisa y se
  detiene (salvo `--force`, que no limpia el estado).
- La copia sombra de `/system/bin` (~64 MB) añade ~26–33 s al flujo; la
  ejecución completa medida desde el arranque hasta `ROOT OK` fue ~31 s
  (sin contar el tiempo de arranque/reinicio ni el toggle de BootRoot).
- El daemon `su` de Sesión 15 no tiene allowlist ni `su` interactivo con
  estado persistente; `cleanup` sin `su` disponible no puede desmontar la
  copia sombra root-owned (el reboot limpia mounts/módulo).
- Los payloads son específicos de SM-G990U3 `G990U3UESOIZK2` / kernel
  5.4.289-qgki (offsets, vermagic, CRC/CFI y direcciones KDP).
- El log redacta el serial (`-s <serial>`) y evita rutas locales; no se
  publican logs con PII.
