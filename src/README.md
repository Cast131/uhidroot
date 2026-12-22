# Organización de fuentes

- `poc_leak_5.4/` — port del leak KASLR/heap de CVE-2026-98499 (MIT,
  derivado de `woshigenm/CVE-2026-98499`).
- `poc_write_5.4/` — primitiva de escritura mínima de CVE-2026-99491 para
  selinux_only (GPL-2.0-only, derivado de `woshigenm/CVE-2026-99491`).
- `poc_capmod/` — parche capability-only de `bprm->cred` + loader de módulo
  (GPL-2.0-only, derivado de `woshigenm/CVE-2026-99491`).
- `mod_kdp_root/` — módulo mínimo de credencial RO para KDP de Samsung
  (GPL-2.0-only).
- `bootroot/` — proyecto Gradle de la app Android BootRoot (UI Material 3
  Expressive; sin keystore, APK ni ruta local del SDK).
- `session15/` — daemon `su` integrado en `poc_capmod` (`--su-daemon`),
  cliente `su`, `su_setup.sh`, `auto_root_cmd.sh`, build y notas de diseño
  (protocolo, socket, permisos y bind mounts con labels preservados).
- `pc-root-tool/` — `root.py` (Python 3.8+, solo stdlib) para automatizar la
  cadena completa por ADB, payloads consolidados/sanitizados en `payloads/`
  y README de uso, doctor, cleanup y limitaciones.
- `pc-root-tool/gui/` — UI de escritorio con CustomTkinter + PyInstaller
  (fuentes, `build.py`, `requirements.txt`, assets, capturas y README); el
  bundle `.app` no se commitea. Incluye `assets/adb-macos` (adb universal de
  Android SDK Platform-Tools, Apache-2.0) como opción para el modo “Del
  bundle”.

Este repositorio no incluye firmware, `boot.img`, `kernel.elf`, APK ni
keystore. Las únicas excepciones de binarios son los payloads precompilados
y sanitizados de `pc-root-tool/payloads/` (ELF y `.ko` sin `debug_info`) y
el `adb-macos` de la GUI; el resto de `src/` es código fuente. Consulta
`../README.md`, `../docs/writeup.md` y `../THIRD_PARTY_NOTICES.md`.
