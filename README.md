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
> establecer automáticamente en cada arranque. **No** es un root
> persistente clásico y requiere SELinux en Permissive después de la
> ejecución.

## Estado

| Elemento | Valor |
|---|---|
| Dispositivo | Samsung SM-G990U3 (Galaxy S21 FE 5G, `r9q`) |
| SO | Android 16 / One UI 8 |
| Kernel | `5.4.289-qgki-32192773-abG990U3UESOIZK2` |
| Build | `G990U3UESOIZK2` |
| Parche de seguridad | 2026-11-05 |
| Resultado | Proceso `uid=0` efímero con todas las capabilities de 5.4; re-aplicación automática en boot (~50–65 s) |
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
- JDK 17, Android SDK platform 36 y build-tools 36.0.0 para el proyecto
  Gradle de BootRoot (wrapper de Gradle 8.14 incluido).
- `adb`, y Shizuku-Next (`moe.shizuku.privileged.api`, v14.0.46-next
  probado) para el contexto `shell` en el arranque.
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
5. Compila `src/poc_capmod` (`caponly.c`); úsalo para obtener el `bprm->cred`
   solo con capabilities (incluido `CAP_SYS_MODULE`) y cargar el módulo con
   las direcciones de runtime; verifica `uid=0` y capabilities completas.
6. Instala Shizuku-Next y configúralo para iniciar en boot mediante
   wireless debugging, con start-on-boot y watchdog activados (el agente
   FOTA de Samsung no existe en este modelo, así que la ruta de inicio con
   system UID no está disponible).
7. Compila e instala `src/bootroot`, ábrelo una vez y autorízalo para
   Shizuku.
8. Coloca `auto_root_cmd.sh`, `mod_kdp_root.ko` y los PoCs compilados en
   `/data/local/tmp`; prueba primero la cadena con **Run now** desde un
   estado limpio en Enforcing.
9. Reinicia con **Auto-root on boot** activado y verifica que `getenforce`
   es Permissive, que `/proc/modules` contiene `mod_kdp_root` y que
   `/sdcard/auto_root_log.txt` termina con `uid=0(root)` y
   `AUTO_ROOT_DONE`.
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
  reinicio. Acepta `--no-reboot`. La desinstalación destructiva completa se
  dejó deliberadamente para una decisión explícita del propietario del
  dispositivo en la investigación original; hay una checklist de
  verificación en
  [docs/analysis/sesion12_pulido_auto_root.md](docs/analysis/sesion12_pulido_auto_root.md).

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
- **Ventana de arranque.** La cadena de auto-root suele completarse unos
  50–65 segundos después del arranque (mediciones: ~52 s, ~54 s, ~63 s).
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
  BootRoot (sin binarios, keystores, APKs, código fuente de Samsung ni
  firmware).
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

Consulta [docs/writeup.md](docs/writeup.md#12-referencias) para la lista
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
