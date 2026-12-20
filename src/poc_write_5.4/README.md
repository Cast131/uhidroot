# poc_write_5.4

Adaptación mínima 5.4 de la primitiva de escritura de CVE-2026-99491
(`selinux_only.c`, derivado de `woshigenm/CVE-2026-99491`, GPL-2.0-only).
Realiza el leak KASLR de CVE-2026-98499 y la escritura UAF de Wacom con
spray de skb para limpiar el global `selinux_enforcing` de Samsung (u otro
objetivo de 8 bytes), sin tracefs, sin parcheo de creds y sin KernelSU.

Compila para arm64 con `aarch64-linux-android34-clang` (ver Makefile). El
timeout de sondeo evdev en esta copia es de 9 s con reintentos para
sobrevivir a la carga del arranque. Consulta `../../docs/writeup.md` para
detalles y salidas crudas sanitizadas en `../../docs/analysis/logs/`.
