# poc_capmod

Payload 5.4 capability-only (`caponly.c`, derivado de
`woshigenm/CVE-2026-99491`, GPL-2.0-only). Detiene un `execve` con
`ptrace(PTRACE_O_TRACEEXIT)` en `de_thread()`, filtra por tracefs la
asignación de `bprm->cred` y usa la primitiva de escritura UAF de Wacom
para parchear solo las palabras de capabilities en `bprm->cred`
(`CapEff=0x0005000e0005000e`, `CapBnd=0x0e`) dejando uid/euid en 2000.
Como la identidad no cambia, Samsung KDP/EL2 acepta la credencial
read-only resultante.

Después puede llamar a `finit_module` (tras una ventana temporal en
Permissive) para cargar `mod_kdp_root.ko` con las direcciones de runtime y,
opcionalmente, ejecutar un comando de shell root. Requiere `/dev/uhid`,
acceso al trigger tracefs `rss_stat` (grupo `readtracefs` de shell) y los
offsets 5.4 correspondientes.

Para la versión con daemon `su` integrado (`--su-daemon`, Sesión 15), ver [../session15/](../session15/).
