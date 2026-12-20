# Notas de análisis y logs sanitizados

Este directorio contiene copias sanitizadas de las notas de investigación
privadas y logs crudos seleccionados que respaldan
[../writeup.md](../writeup.md).

## Sanitización aplicada

Las siguientes categorías se eliminaron o reemplazaron antes de publicar:

- Número de serie ADB e identificadores locales del dispositivo →
  `REDACTED_SERIAL` / redacción neutra.
- Usuario local y rutas del host → `~/` / `REDACTED_USER`.
- Direcciones IPv4 privadas → `REDACTED_IP`.
- SSID Wi-Fi y valores MAC/BSSID → `REDACTED_SSID` / `REDACTED_MAC`.
- UID instalado de la app e identificadores de proceso específicos del
  paquete → `REDACTED_UID` / `u0_aREDACTED`.
- Fingerprint del certificado de firma local / referencias a keystore →
  eliminados o descritos sin secretos.
- Handles personales y direcciones de correo → redactados; los créditos
  de proyectos públicos upstream se mantienen en
  `THIRD_PARTY_NOTICES.md` y `docs/writeup.md`.
- Los logs crudos con salida de serial/IP se copiaron solo tras redactarlos;
  los logs crudos grandes y los no relacionados se dejaron fuera por
  completo.

En este directorio no quedan secretos de autorización de wireless
debugging, tokens de auth, claves privadas, contraseñas de keystore ni
información de cuentas personales. El script público
`scripts/sanitize_check.sh` escanea el árbol buscando estas categorías.

## Archivos

- `base_validation.txt` — validación de base/entry de `kernel.elf`.
- `symbols_initial.txt` — búsqueda inicial de kallsyms.
- `wacom_findings.txt` — notas de inlining/offsets de Wacom.
- `uhid_worker_offset.txt` — offsets de `uhid_device.worker` / `waitq`.
- `cred_selinux_offsets.txt` — offsets 5.4 de `cred`/SELinux.
- `cve_99491_analysis.txt` — análisis 5.4 de CVE-2026-99491.
- `trace_empirical.txt` — formato del oráculo tracefs de `prepare_creds`.
- `sesion7_*.txt` — análisis KDP, pivote capability-only, notas de
  KernelSU/usermodehelper.
- `sesion8_kdp_root.txt` — build y resultado del módulo KDP mínimo.
- `sesion9_shell_enforcing.txt` — hallazgos de shell root y Enforcing.
- `sesion10_enforcing_fds.txt` — hallazgos de fds nuevos/PTY/Enforcing.
- `sesion11_auto_trigger.txt` — cadena de arranque Shizuku-Next + BootRoot.
- `sesion12_pulido_auto_root.md` — toggle, log, desinstalación y rollback.
- `sesion13_m3_expressive.md` — rediseño Gradle/Material 3 Expressive.
- `logs/` — diez logs crudos sanitizados seleccionados de las etapas
  clave.
