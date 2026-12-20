# Public repository notes

## Sesión 14 — Writeup público (2026-12-19)

**Nota de alcance:** el directorio privado de investigación no se modificó
(solo se leyó), de acuerdo con la regla de la sesión. Este `NOTES.md` vive
en el repositorio público y recoge el resumen de la sesión 14.

### Objetivo

Preparar un repositorio público sanitizado con el writeup técnico, la
cronología de las 13 sesiones, análisis/logs seleccionados, fuentes sin
binarios, app BootRoot sin secretos, posts para Reddit/XDA y el estado de
divulgación responsable.

### Resultado

- Repositorio creado en `uhidroot-public/` (fuera del árbol privado).
- **Sanitización**: `scripts/sanitize_check.sh` ejecutado sobre todo el
  árbol público → **sin coincidencias (salida vacía, rc=0)**.
- **Build de fuentes**: los tres PoCs C copiados compilan con NDK clang 21
  sin errores; el proyecto Gradle público de BootRoot compila en copia
  temporal (`assembleRelease` → `BUILD SUCCESSFUL`, APK unsigned; no se
  dejó ningún binario en el repo público).
- **Tamaño total**: ~1.3 MB, 73 archivos (aprox. 1.3 MB tras añadir este
  `NOTES.md`; `docs/` ~1.0 MB, `src/` ~272 KB, `scripts/` ~12 KB).
- **Divulgación responsable**: CVE-2026-98499 (publicado 2026-10-18, CVSS
  8.1 HIGH) y CVE-2026-99491 (publicado 2026-11-19) son públicos en NVD,
  con commits de fix upstream; el build objetivo no incluye los fixes
  (confirmado empíricamente). No hay 0-day no divulgado en la cadena; el
  abuso de la API KDP de Samsung no es una vulnerabilidad de memoria
  separada. Documentado en `docs/responsible_disclosure.md`.

### Archivos creados en `uhidroot-public/`

- `README.md` — overview, TL;DR, requisitos, reproducción en 10 pasos,
  deshacer, limitaciones, créditos, disclaimer y licencia.
- `DISCLAIMER.md` — uso solo en dispositivo propio, sin garantía, riesgos.
- `LICENSE` — GPL-2.0 (razón: los derivados de CVE-2026-99491 son
  GPL-2.0-only); `LICENSES/MIT-CVE-2026-98499.txt` — MIT del componente
  98499; `THIRD_PARTY_NOTICES.md` — atribuciones y notas de licencia.
- `.gitignore` — excluye builds, APKs, `.ko`, keystores, `local.properties`,
  logs y artefactos.
- `NOTES.md` — este resumen.
- `scripts/sanitize_check.sh` — auditoría de PII/secretos (sale vacía en
  árbol limpio).
- `scripts/uninstall_all.sh` — copia sanitizada del script idempotente de
  desinstalación.
- `docs/writeup.md` — paper técnico (~5,700 palabras) con abstract,
  mitigaciones, port 5.4 de los dos CVE, bypass KDP, build del módulo en
  macOS, auto-trigger, estado final, limitaciones, trabajo relacionado,
  reproducibilidad y referencias.
- `docs/timeline.md` — cronología resumida de las 13 sesiones.
- `docs/responsible_disclosure.md` — estado NVD/fixes/comprobación de
  0-day no divulgado.
- `docs/post_reddit.md` y `docs/post_xda.md` — borradores de post corto
  (con enlace a `Cast131/uhidroot`).
- `docs/analysis/` — 16 notas seleccionadas sanitizadas + `README.md` con
  las redacciones aplicadas.
- `docs/analysis/logs/` — 10 logs crudos seleccionados y sanitizados.
- `docs/images/` — 5 capturas sanitizadas de la UI Material 3 Expressive
  (`s13_ui_main.png`, `s13_ui_running.png`, `s13_ui_log_dialog.png`,
  `s13_ui_dynamic_palette.png`, `s13_ui_final_palette.png`).
- `src/poc_leak_5.4/` — `poc.c`, `Makefile`, `README.md`.
- `src/poc_write_5.4/` — `selinux_only.c`, `Makefile`, `README.md`.
- `src/poc_capmod/` — `caponly.c`, `Makefile`, `README.md`.
- `src/mod_kdp_root/` — `mod_kdp_root.c`, `Makefile`, `README.md`.
- `src/bootroot/` — proyecto Gradle completo sin secretos ni artefactos:
  `settings.gradle`, `build.gradle` (sin signingConfigs/keystore),
  `gradle.properties`, `gradlew`, `gradlew.bat`, `gradle/wrapper/`,
  `local.properties.example`, `src/main/...`, `README.md`.
- `src/README.md` — mapa de fuentes y notas de licencias.

### Sanitización aplicada

- Serial ADB → `REDACTED_SERIAL`.
- Ruta local de usuario → `~/`; usuario local → `REDACTED_USER`;
  host local → `REDACTED_HOST`.
- IP privada → `REDACTED_IP`.
- SSID → `REDACTED_SSID`; MAC/BSSID → `REDACTED_MAC`.
- UID instalado de BootRoot → `REDACTED_UID`; `u0_aREDACTED`.
- Fingerprint/cert SHA-256 y hashes de 64 hex que aparecían en notas →
  `REDACTED_CERT_SHA256`/`REDACTED_HEX64`; se eliminó la mención a
  archivo de keystore local y contraseñas en `build.gradle` (no se incluye
  keystore ni `local.properties`).
- Handles/emails personales: ninguno en los archivos copiados; el email del
  autor upstream en la cabecera MIT/GPL se eliminó manteniendo el copyright.
- Logs: solo se copiaron 10 logs pequeños revisados y sanitizados; los
  logs crudos grandes o con PII quedaron fuera.

### Excluido del repo público y por qué

- **Firmware, `boot.img`/`boot.img.lz4`, `kernel.elf`, kallsyms, vendor_boot,
  vbmeta y árbol fuente Samsung 5.4** — propiedad de Samsung, tamaño grande;
  el usuario debe obtenerlos de su propio firmware/OSRC. No redistribuir.
- **APKs firmados, `.ko`, binarios de PoCs, `builds/`, keystore local,
  `bootroot.apk`, `.gradle/`, `build/`, `local.properties`** — binarios y
  secretos de firma; el repo solo contiene fuentes y el wrapper de Gradle.
- **Logs crudos no sanitizados / logs de 21–23 MB / salidas de
  desensamblado masivas (p. ej. `sel_core_disasm.txt` 7.5 MB)** — PII,
  tamaño y ruido; se incluyen notas de análisis y 10 logs representativos
  sanitizados.
- **Captura del launcher con widget del tiempo** — mostraba una ubicación
  local; excluida. Las capturas de BootRoot sí se incluyeron (sin PII).
- **`NOTES.md` privado completo** — contiene referencias locales/PII y no
  se tocó; el resumen público está en este archivo y la cronología en
  `docs/timeline.md`.
- **Contraseña/keystore de firma** — no publicados; `src/bootroot/build.gradle`
  deja el signing sin configurar para que cada usuario use su propia
  keystore local.
- **Repos de terceros (KernelSU, Root-My-Galaxy-Payloads, etc.)** — solo
  referenciados; no se redistribuyen.

### Pendiente / notas de publicación

- Publicado en `https://github.com/Cast131/uhidroot`; los enlaces
  `YOUR_GITHUB_USER` de `docs/post_reddit.md` y `docs/post_xda.md` ya
  apuntan a `Cast131/uhidroot`.
- Verificar de nuevo el estado NVD de ambos CVE antes de publicar (el
  estado consultado el 2026-12-19 era `Received`).
- Si se desea notificar a Samsung el abuso de la interfaz KDP (no es un
  0-day no divulgado), hacerlo por su canal de seguridad; no bloquea la
  publicación de los CVE ya públicos.
- El desinstalador completo (`scripts/uninstall_all.sh` sigue sin ejecutarse
  de forma destructiva; probar en un dispositivo desechable antes de
  anunciarlo como probado end-to-end.

### Actualización — documentación en español y visibilidad (2026-12-19)

- README, writeup técnico, cronología, divulgación responsable, posts de
  Reddit/XDA, disclaimer, avisos de terceros, READMEs de análisis y de
  fuentes traducidos al español.
- Título llamativo y palabras clave de búsqueda añadidos al README
  (root Samsung Galaxy S21 FE, SM-G990U3, Android 16, One UI 8, kernel
  5.4, bootloader bloqueado, Knox 0x0, CVE-2026-98499, CVE-2026-99491,
  Shizuku-Next, KDP, auto-root).
- Descripción y topics del repositorio de GitHub actualizados para
  búsqueda; repo público: https://github.com/Cast131/uhidroot
- `docs/writeup.md` en español: ~5974 palabras; `scripts/sanitize_check.sh`
  sigue saliendo vacío (rc=0).
