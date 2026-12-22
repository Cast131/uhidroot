# Root en Galaxy S21 FE 5G (SM-G990U3) con Android 16 y bootloader bloqueado — 2 CVE, bypass de KDP y auto-root en cada arranque

**Repositorio:** <https://github.com/Cast131/uhidroot>

Guía técnica completa, writeup y fuentes sanitizadas de una cadena de root
en memoria para el Samsung Galaxy S21 FE 5G (SM-G990U3) con Android 16 /
One UI 8, kernel 5.4.289-qgki y bootloader bloqueado. Combina las
vulnerabilidades públicas de Wacom CVE-2026-98499 y CVE-2026-99491 con un
módulo mínimo compatible con KDP de Samsung, y se re-aplica en cada
arranque mediante Shizuku-Next y una pequeña app Android llamada BootRoot.

**Palabras clave:** root Samsung Galaxy S21 FE, SM-G990U3, Android 16, One
UI 8, kernel 5.4, bootloader bloqueado, Knox 0x0, CVE-2026-98499,
CVE-2026-99491, Shizuku-Next, KDP, auto-root, root en memoria.

> **TL;DR:** Root efímero en memoria en SM-G990U3 con One UI 8 y bootloader
> bloqueado, manteniendo Knox en `0x0`; el proceso root se vuelve a
> establecer automáticamente en cada arranque y **Root Checker Basic
> (joeykrim) + Basic Root Checker (iboalali) confirman root** mediante un
> `su` funcional. **No** es un root persistente clásico y requiere SELinux
> en Permissive después de la ejecución.

## Estado

| Elemento | Valor |
|---|---|
| Dispositivo | Samsung SM-G990U3 (Galaxy S21 FE 5G, `r9q`) |
| SO | Android 16 / One UI 8 |
| Kernel | `5.4.289-qgki-32192773-abG990U3UESOIZK2` |
| Build | `G990U3UESOIZK2` |
| Parche de seguridad | 2026-11-05 |
| Resultado | Proceso `uid=0` efímero con todas las capabilities de 5.4, `su` funcional y re-aplicación automática en boot (~60–90 s, incluye ~26–33 s de copia sombra) |
| Root Checker | PASS — Root Checker Basic (joeykrim) + Basic Root Checker (iboalali) detectan root vía `su` |
| GUI de escritorio | `src/pc-root-tool/gui/` (CustomTkinter + PyInstaller); bundle macOS 52 MB, ad-hoc; probada con dispositivo real |
| Bootloader | Bloqueado; no se usó desbloqueo |
| Knox warranty bit | `0x0` (sin cambios) |
| SELinux | Enforcing antes de ejecutar; Permissive después de la cadena (necesario para cargar el módulo) |
| `/system` / particiones | Sin modificar |
| Probado en | Una unidad SM-G990U3 propia; no es un exploit universal |

## Requisitos

- Un SM-G990U3 propio con el build `G990U3UESOIZK2` / kernel 5.4.289-qgki
  correspondiente. No lo ejecutes en un dispositivo que no sea tuyo.
- El firmware del dispositivo para extraer tu propia copia de `kernel.elf`
  y kallsyms (el firmware y `kernel.elf` **no** se incluyen).
- Android NDK r30 (clang 21) o un wrapper clang de Android aarch64
  compatible; `ld.lld`/`llvm-objcopy`/`llvm-objdump`/`llvm-nm`/`llvm-readelf`
  y Python 3 para los PoCs de leak/write.
- El árbol fuente Linux 5.4.289 de Samsung más el delta OIZK2 para compilar
  `mod_kdp_root.ko` (el árbol fuente no se redistribuye aquí).
- JDK 17, Android SDK platform 36, build-tools 36.0.0 y Gradle 8.14
  (wrapper incluido) para el proyecto Gradle de BootRoot con UI Material 3
  Expressive.
- `adb`, y Shizuku-Next (`moe.shizuku.privileged.api`, v14.0.46-next
  probado) para el contexto `shell` en el arranque.
- Para la automatización desde PC: Python 3.8+ (solo biblioteca estándar)
  y `adb` en `PATH` o `--adb-path /ruta/a/adb`.
- Para la GUI de escritorio: Python 3.12+ con Tk 8.6/9.0 en macOS (el
  Python 3.9/Tk 8.5 del sistema no renderiza CustomTkinter en macOS 26),
  `customtkinter>=5.2.0`, `pillow` y `pyinstaller` (solo para el bundle);
  `adb` del sistema, el `adb-macos` incluido en el bundle o **Browse adb**.
- Una forma de ejecutar los PoCs como usuario `shell` con acceso a
  `/dev/uhid` y al trigger de tracefs `rss_stat` (los grupos estándar del
  uid 2000 `shell` en este dispositivo tienen ambos).

## Cómo reproducir (versión corta)

Consulta [docs/writeup.md](docs/writeup.md) para el paper técnico completo
y las tablas de offsets. La secuencia resumida es:

1. Extrae `kernel.elf` y los símbolos de tu propia copia del firmware;
   verifica las direcciones de enlace de tu build.
2. Compila `src/poc_leak_5.4` (`poc.c`) y confirma el leak de
   `uhid_device` y del slide KASLR del thunk CFI desde el dominio `shell`.
3. Compila `src/poc_write_5.4` (`selinux_only.c`) y verifica que escribir
   el global `selinux_enforcing` de Samsung cambia `getenforce` a Permissive.
4. Compila `mod_kdp_root.ko` contra el árbol 5.4.289 correspondiente con
   vermagic exacto, CRCs de MODVERSIONS reconstruidos, wrappers compatibles
   con CFI y modo global de stack protector.
5. Compila `src/session15` (`poc_capmod` con `--su-daemon`, `su`, `su_setup.sh`);
   usa `--su-daemon` para obtener el `bprm->cred` solo con capabilities,
   cargar el módulo y lanzar el daemon `su` en memoria; verifica `uid=0`,
   capabilities completas y `/system/bin/su -c id`.
6. Instala Shizuku-Next y configúralo para iniciar en boot mediante
   wireless debugging, con start-on-boot y watchdog activados (el agente
   FOTA de Samsung no existe en este modelo, así que la ruta de inicio con
   system UID no está disponible).
7. Compila e instala `src/bootroot`, ábrelo una vez y autorízalo para
   Shizuku.
8. Coloca `auto_root_cmd.sh` (versión Sesión 15), `su_setup.sh`, `su`,
   `poc_capmod` actualizado, `mod_kdp_root.ko` y los PoCs en
   `/data/local/tmp`; prueba primero la cadena con **Run now** desde un
   estado limpio en Enforcing.
9. Reinicia con **Auto-root on boot** activado y verifica que `getenforce`
   es Permissive, que `/proc/modules` contiene `mod_kdp_root`, que
   `/sdcard/auto_root_log.txt` termina con `su_ready=1`, `uid=0(root)` y
   `AUTO_ROOT_DONE`, y que `/system/bin/su -c id` devuelve `uid=0`.
10. Para eliminar la configuración, revisa y ejecuta
    [scripts/uninstall_all.sh](scripts/uninstall_all.sh) desde una shell
    root o con adb. Detiene la app, desinstala BootRoot y Shizuku-Next,
    elimina archivos de trabajo y grants, desactiva wireless debugging,
    limpia la entrada de accesibilidad correspondiente, intenta `rmmod` y
    reinicia.

## Cómo deshacer

- **Desactivación temporal:** abre BootRoot, apaga **Auto-root on boot**,
  reinicia y verifica que `getenforce` está en Enforcing, que
  `mod_kdp_root` no aparece en `/proc/modules` y que
  `/sdcard/auto_root_log.txt` no reaparece.
- **Desinstalación completa:** revisa y ejecuta `scripts/uninstall_all.sh`.
  El script es idempotente e imprime el estado de cada paso; termina con un
  reinicio y acepta `--no-reboot`. También intenta detener el daemon `su`,
  desmontar los bind mounts de Sesión 15 (`/system/bin` y `/data/local/*/su`)
  y borrar la copia sombra y los archivos `su`; si se ejecuta como `shell`
  sin root, los pasos que requieren root pueden fallar y el reinicio final
  limpia daemon, mounts y módulos. La desinstalación destructiva completa se
  dejó deliberadamente para una decisión explícita del propietario del
  dispositivo; hay una checklist de verificación en
  [docs/analysis/sesion12_pulido_auto_root.md](docs/analysis/sesion12_pulido_auto_root.md).

## Quick root from PC

Automatización completa de la cadena por ADB desde un dispositivo recién
reiniciado (Enforcing, sin módulos, sin daemon `su` ni bind mounts):

```bash
python3 src/pc-root-tool/root.py --serial <id> --verbose
python3 src/pc-root-tool/root.py --serial <id> --dry-run
python3 src/pc-root-tool/root.py doctor --serial <id>
python3 src/pc-root-tool/root.py cleanup --serial <id> --dry-run
```

- Requisitos: Python 3.8+ (solo stdlib), `adb` en `PATH` o `--adb-path`,
  depuración USB activa y pantalla desbloqueada. Opciones: `--force`,
  `--skip-verify-checker`, `--cleanup`.
- El script comprueba fingerprint/parche/estado limpio, empuja los 7
  payloads a `/data/local/tmp` verificando SHA-256, ejecuta
  `poc_write_5.4 --enforcing-global`, `poc_capmod --su-daemon` y
  `su_setup.sh`, verifica `/data/local/tmp/su -c id` y
  `/system/bin/su -c id` (`uid=0`, Permissive), y si están instaladas lanza
  Root Checker Basic y Basic Root Checker (veredicto best-effort por UI).
- Probado en SM-G990U3 limpio (2026-12-21): pasos 1–7 `OK`, ambos checkers
  `PASS`, salida `ROOT OK`, exit 0 (~31 s desde el arranque). Si BootRoot
  tiene auto-root en boot activado, desactívalo antes de reiniciar para la
  prueba limpia; después puede volver a activarse.
- No modifica `/system` de forma persistente. `cleanup` desmonta los bind
  mounts y borra los payloads/copia sombra; requiere reboot para limpiar
  módulo/credenciales/Permissive. Detalles y limitaciones en
  [src/pc-root-tool/README.md](src/pc-root-tool/README.md).

## GUI de escritorio

`src/pc-root-tool/gui/` añade una UI oscura con CustomTkinter + PyInstaller
para macOS/Linux/Windows (probada en macOS 26 x86_64 con Python 3.12 / Tk 9):
StatusCard (estado, serial redactado, fingerprint, parche y SELinux),
selector de `adb` (Auto / Sistema / Del bundle / Manual + Browse), botones
**Doctor**, **Cleanup**, **Uninstall everything** (doble confirmación) y
**▶ EJECUTAR ROOT** con diálogo de confirmación, barra de 7 pasos, log con
colores + Copy/Save, y **About** con limitaciones, disclaimer y créditos. La
UI no reescribe `root.py`: lo ejecuta como subproceso (cola + `after(50)` y
cierre limpio del proceso hijo; en el bundle usa `--root-cli`).

```bash
cd src/pc-root-tool/gui
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python3 main.py            # desarrollo
python3 build.py --clean   # dist/uhidroot.app (macOS, ~52 MB, no se commitea)
```

- Probada en SM-G990U3 limpio: estado limpio, Doctor, pasos 1–7 OK, ambos
  Root Checker PASS, `ROOT OK` y 100 %, Cleanup verificado, About y cierre
  durante una operación sin procesos huérfanos.
- El bundle macOS incluye `root.py`, `payloads/` y `adb-macos` (universal,
  Apache-2.0); la build local queda firmada ad-hoc y se abre con doble clic;
  para distribuir usa Developer ID + notarización o GitHub Releases.
- Limitaciones, build y capturas:
  [src/pc-root-tool/gui/README.md](src/pc-root-tool/gui/README.md).
  Nota: **Cleanup borra los payloads de `/data/local/tmp`**; tras Cleanup +
  reboot el auto-root de BootRoot no tendrá scripts hasta volver a ejecutar
  `root.py` o la GUI (que los empuja de nuevo).

![GUI uhidroot](src/pc-root-tool/gui/assets/screenshots/idle.png)

## Cómo verificar root

Con el auto-root activo (espera ~60–90 s desde el arranque; la copia sombra
de `/system/bin` para `su` añade ~26–33 s), ejecuta desde el host:

```bash
adb -d shell getenforce
adb -d shell "grep mod_kdp_root /proc/modules"
adb -d shell /system/bin/su -c "id; getenforce"
adb -d shell "tail -20 /data/local/tmp/su.log"
```

Salida esperada: `Permissive`, `mod_kdp_root ... Live`, `uid=0(root)
gid=0(root) groups=0(root) context=u:r:kernel:s0` y el daemon `su`
registrado en `su.log`. `adb shell` normal sigue siendo `uid=2000`; el root
se obtiene mediante `/system/bin/su` (cliente) → daemon en
`/data/local/tmp/su.sock`.

Checkers probados:

| App | Paquete | Veredicto |
|---|---|---|
| Root Checker Basic (joeykrim) 6.5.12 | `com.joeykrim.rootcheck` | **PASS** — “Congratulations! Root access is properly installed on this device!” |
| Basic Root Checker (iboalali) | `com.iboalali.basicrootchecker` | **PASS** — “Tu dispositivo tiene acceso root” (la etiqueta “vía Magisk” es una heurística de la app; no hay Magisk instalado) |

Si Root Checker no detecta root, revisa que `/system/bin/su` exista y sea
ejecutable, que `/data/local/tmp/su.sock` exista y que `su.log` muestre las
peticiones de la app. El daemon muere al reiniciar y se recrea en el
siguiente boot.

## Limitaciones conocidas

- **Se requiere SELinux Permissive.** `finit_module` es denegado en
  Enforcing para el dominio `shell` incluso con `CAP_SYS_MODULE`; la cadena
  cambia `selinux_enforcing` a Permissive y lo deja así. La credencial root
  tiene dominio `u:r:kernel:s0`, por lo que Enforcing bloquea la ejecución
  de binarios del sistema y el acceso a `/data/local/tmp`; un root funcional
  en Enforcing necesitaría un dominio SELinux propio de `su`/`ksu`.
- **Sin root persistente ni daemon `su`.** El módulo vive solo en memoria y
  el reinicio lo elimina; BootRoot vuelve a ejecutar la cadena
  automáticamente en cada arranque. El proceso root termina tras la
  verificación.
- **Ventana de arranque.** La cadena de auto-root + `su` suele completarse
  unos 60–90 segundos después del arranque (mediciones base: ~52 s, ~54 s,
  ~63 s, más ~26–33 s de la copia sombra de `/system/bin` para `su`).
  Depende de que Shizuku-Next arranque con wireless debugging y del
  contexto `shell`.
- **Dependencia de CVE.** CVE-2026-98499 y CVE-2026-99491 son públicos y
  están corregidos upstream; este build de vendor no tiene los fixes. Una
  futura actualización de Samsung que los incluya romperá la cadena. El
  build del módulo es específico de este kernel 5.4.289-qgki (offsets,
  vermagic, CRCs, IDs de tipo CFI, direcciones KDP).
- **Fiabilidad.** El reclaim de 99491 es probabilístico y puede provocar
  panic si falla; los reintentos y comprobaciones de residuo reducen pero
  no eliminan el riesgo. La carga alta del arranque es el peor entorno, de
  ahí la espera de load y los reintentos del script de boot.
- **Prueba end-to-end del desinstalador.** El script de desinstalación se
  validó sintácticamente y se escribió para ejecución idempotente desde
  shell root, pero la prueba destructiva final no se ejecutó durante la
  sesión de pulido.
- **Dispositivo específico.** Probado solo en SM-G990U3 (`G990U3UESOIZK2`).
  Otros modelos/builds requieren re-derivar desde sus propias imágenes de
  kernel.
- **Daemon `su` sin allowlist.** Acepta cualquier cliente local que pueda
  conectar a `/data/local/tmp/su.sock` (modo `0666`); solo registra
  `uid`/`pid`/comando en `/data/local/tmp/su.log`. No hay UI de permisos ni
  allowlist por paquete; con SELinux Permissive cualquier app local con
  acceso puede ejecutar comandos root. Añadir allowlist es trabajo futuro.
- **`su` interactivo sin estado persistente.** Cada línea se ejecuta en un
  `/system/bin/sh -c` nuevo; `cd` y variables no persisten entre líneas.
  Basta para Root Checker, pero no es una shell interactiva completa.
- **Copia sombra y tiempo de boot.** Para exponer `/system/bin/su` sin tocar
  `/system` se copia `/system/bin` (~64 MB) a
  `/data/local/tmp/.su_bin_shadow`, se preservan sus contextos SELinux y se
  hace bind mount sobre `/system/bin`; esto añade ~26–33 s al auto-root.
  `/system/xbin/su`, `/sbin/su`, `/su/bin/su` y `/magisk/.core/bin/su` no
  existen en este layout Android 16 y no se crean; `/system/bin/su` es
  suficiente para los checkers probados.
- **Permissive obligatorio también para `su`.** No hay `su` funcional en
  Enforcing con este diseño; el daemon y el módulo viven en memoria, no
  tienen watchdog y desaparecen al reiniciar.

## Estructura del repositorio

- [docs/writeup.md](docs/writeup.md) — paper técnico completo (abstract,
  mitigaciones, ports de CVE, bypass KDP, build del módulo, auto-trigger,
  límites).
- [docs/timeline.md](docs/timeline.md) — resumen de las 13 sesiones de
  investigación.
- [docs/responsible_disclosure.md](docs/responsible_disclosure.md) — estado
  de los CVE, commits de fix y evaluación de divulgación.
- [docs/analysis/](docs/analysis/) — notas sanitizadas y logs crudos
  seleccionados y sanitizados.
- [docs/images/](docs/images/) — capturas sanitizadas de la UI Material 3
  Expressive de BootRoot.
- [src/](src/) — fuentes sanitizadas de PoCs/módulo y proyecto Gradle de
  BootRoot. No incluye keystores, APKs, firmware ni código fuente de
  Samsung; la excepción son los payloads precompilados y sanitizados de
  `src/pc-root-tool/payloads/` (debug info eliminada) usados por el script
  de PC.
- [src/session15/](src/session15/) — daemon `su` integrado en `poc_capmod`
  (`--su-daemon`), cliente `su`, `su_setup.sh`, `auto_root_cmd.sh` y notas
  de protocolo/permisos.
- [src/pc-root-tool/](src/pc-root-tool/) — `root.py` (Python 3.8+), payloads
  consolidados y README para ejecutar la cadena completa desde PC por ADB.
- [src/pc-root-tool/gui/](src/pc-root-tool/gui/) — UI de escritorio
  (CustomTkinter + PyInstaller), fuentes, assets, capturas y README; el
  bundle `.app` no se commitea.
- [scripts/uninstall_all.sh](scripts/uninstall_all.sh) — script de rollback.
- [scripts/sanitize_check.sh](scripts/sanitize_check.sh) — auditoría de
  PII/secretos usada antes de publicar.
- [docs/post_reddit.md](docs/post_reddit.md) y
  [docs/post_xda.md](docs/post_xda.md) — posts cortos para la comunidad.

## Créditos y referencias

- Investigación upstream de CVE-2026-98499 y CVE-2026-99491 por
  **woshigenm**: <https://github.com/woshigenm/CVE-2026-98499> y
  <https://github.com/woshigenm/CVE-2026-99491>.
- KernelSU y **Root-My-Galaxy-Payloads** por el patrón de diseño
  Samsung KDP/RKP/DEFEX: <https://github.com/tiann/KernelSU>,
  <https://github.com/BuSung-dev/Root-My-Galaxy-Payloads>.
- **S24U-99491-RootTimer** por el hallazgo de capability-only en KDP:
  <https://github.com/mense/S24U-99491-RootTimer>.
- **ghostlock-a17** por la investigación de usermode-helper en 6.12:
  <https://github.com/mobilehackinglab/ghostlock-a17>.
- **Shizuku** y **Shizuku-Next** por la IPC de shell y el arranque en boot:
  <https://github.com/RikkaApps/Shizuku>,
  <https://github.com/rushiranpise/Shizuku-Next>.
- **UniRoot-Next**: <https://github.com/MahanYTT/UniRoot-Next>.
- **dirtyfrag**: <https://github.com/v4bel/dirtyfrag>.

Consulta [docs/writeup.md](docs/writeup.md#15-referencias) para la lista
completa de referencias, incluidos enlaces a NVD y commits de fix del
kernel.

## Aviso legal

Este repositorio es material de investigación y educación para **tu propio
dispositivo**. Ejecutar la cadena puede anular garantías, bloquear un
dispositivo, borrar datos, debilitar la seguridad o violar términos de
servicio. No está afiliado a Samsung, Google ni a los autores upstream. Lee
[DISCLAIMER.md](DISCLAIMER.md) antes de usar cualquier contenido. Es tu
responsabilidad cumplir las leyes locales y obtener autorización explícita
para cualquier dispositivo que no sea tuyo.

## Licencia

El repositorio combinado está bajo **GPL-2.0** porque `src/poc_write_5.4`
y `src/poc_capmod` derivan del repositorio GPL-2.0-only de CVE-2026-99491;
el derivado de CVE-2026-98499 es MIT. Consulta [LICENSE](LICENSE),
[LICENSES/MIT-CVE-2026-98499.txt](LICENSES/MIT-CVE-2026-98499.txt) y
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Si reimplementas desde
cero la primitiva de escritura de 99491, MIT o Apache-2.0 sería la
licencia recomendada para tu código clean-room; la obligación GPL-2.0 aquí
aplica a las fuentes derivadas existentes.
