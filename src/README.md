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

Este repositorio no incluye binarios precompilados, `.ko`, APK, keystore,
firmware, `boot.img` ni `kernel.elf`. Consulta `../README.md`,
`../docs/writeup.md` y `../THIRD_PARTY_NOTICES.md`.
