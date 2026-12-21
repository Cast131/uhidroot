# Sesión 15 — `su` funcional y Root Checker

Implementación mínima de un `su` funcional para la cadena de root efímero del
SM-G990U3 (`G990U3UESOIZK2`, kernel 5.4.289-qgki). El objetivo es que apps
como Root Checker Basic detecten root sin modificar `/system` de forma
persistente ni instalar un gestor tipo Magisk/KernelSU.

## Archivos

- `poc_capmod.c` — versión actualizada de `src/poc_capmod/caponly.c` con la
  opción `--su-daemon`; el daemon `su` se implementa en este archivo
  (funciones `su_*`). Compila como `/data/local/tmp/poc_capmod`.
- `su_daemon.c` — prototipo standalone del daemon (mismo protocolo); no se
  usa en el auto-root porque DEFEX bloquea ejecutar binarios de
  `/data/local/tmp` como root (ver más abajo).
- `su.c` — cliente `/data/local/tmp/su`.
- `su_setup.sh` — script root que crea la copia sombra de `/system/bin`,
  preserva labels y hace los bind mounts.
- `auto_root_cmd.sh` — script de auto-root actualizado (pasa `--su-daemon` e
  invoca `su_setup.sh`).
- `build.sh` — compilación con NDK (`ANDROID_NDK` configurable).

## Daemon

El daemon nace por `fork()` del hijo que ya es root tras cargar
`mod_kdp_root` (no se hace `exec` de ningún binario en `/data/local/tmp`, lo
que evita `[DEFEX] Safeplace violation [...] child=/data/local/tmp/su_daemon`
y el código 137). El hijo del fork hace `setsid()`, `chdir("/")`, redirige
stdio a `/dev/null`, se renombra a `su_daemon` con `prctl(PR_SET_NAME)` y
queda escuchando en:

- Socket: `/data/local/tmp/su.sock` (AF_UNIX, SOCK_STREAM, modo `0666`).
- PID: `/data/local/tmp/su_daemon.pid`.
- Log: `/data/local/tmp/su.log` (modo `0644`).

Protocolo por conexión:

1. Cliente → daemon: `uint32` big-endian con la longitud del comando +
   bytes UTF-8 del comando.
2. El daemon ejecuta `/system/bin/sh -c CMD` (fork + pipes) y captura
   stdout y stderr **por separado**.
3. Daemon → cliente: `uint32 stdout_len`, `uint32 stderr_len`,
   `int32 exit_status` (todos big-endian) + bytes de stdout + bytes de
   stderr.

Cada petición se registra con `SO_PEERCRED` (`uid`, `pid`) y el comando:

```
[2026-12-21 16:27:54] peer uid=10336 pid=14174 cmd=id
```

**Permisos/seguridad:** el daemon es mínimo y acepta **cualquier cliente
local** que pueda conectar al socket; no hay allowlist por paquete ni UI de
permisos (solo registro). Con SELinux Permissive y el socket `0666`, cualquier
app local con acceso a `/data/local/tmp` puede ejecutar comandos como root.
Es una limitación consciente de este prototipo de investigación; añadir
allowlist/gestión de permisos es trabajo futuro. El daemon y el módulo viven
en memoria y desaparecen al reiniciar; no hay watchdog.

## Cliente `su`

`/data/local/tmp/su` (C, arm64 PIE):

- `su -c "cmd"` / `su -c cmd`: envía un comando, imprime stdout y stderr en
  sus descriptores correspondientes y devuelve el exit status del daemon.
- `su` interactivo: lee líneas de stdin y las envía en orden; es línea a
  línea sobre un `/system/bin/sh -c` nuevo (no conserva `cd` ni variables
  entre líneas). Si una línea empieza por `exec `, el cliente sale tras
  imprimir la respuesta para emular que `exec` reemplaza la shell.
- Si el socket no existe o no responde: error y exit `127`.

### Por qué `exec ...` y stdout/stderr separados

- **Root Checker Basic (`com.joeykrim.rootcheck` 6.5.12)** ejecuta `su`
  interactivo y escribe `exec id\n` en stdin sin cerrar el pipe; una shell
  real reemplazaría el proceso por `id` y terminaría. Nuestro cliente sale
  tras procesar una línea `exec ...`; sin ese comportamiento Root Checker se
  quedaba esperando y reportaba “Second attempt: No response from this
  device”.
- **Basic Root Checker (`com.iboalali.basicrootchecker`, libsu)** usa un
  centinela UUID en stdout **y** stderr:
  `__RET=$?;echo <UUID>;echo <UUID> >&2;echo $__RET;unset __RET`. El daemon
  devuelve stdout y stderr separados y el cliente los escribe en los
  descriptores correspondientes; si se fusionan (stderr→stdout), el hilo
  lector de stderr de libsu nunca recibe su UUID y la app se queda en
  “Comprobando root…”.

## Bind mounts y contextos SELinux

En el layout Android 16 de este dispositivo no existen `/system/xbin`,
`/sbin`, `/data/local/xbin`, `/su` ni `/magisk`, y `/` y `/system` son
read-only. Root Checker Basic 6.5.12 escanea `/system/bin/su`,
`/system/xbin/su`, `/sbin/su`, `/system/xbin/sudo`, `/magisk/.core/bin/su`,
`/su/bin/su` y `<cada entrada de PATH>/su`; con `/system/bin/su` presente y
funcional es suficiente.

`su_setup.sh`:

1. Copia `/system/bin` (~64 MB, 459 entradas) a
   `/data/local/tmp/.su_bin_shadow`, añade `su` (EL 0755) y **preserva el
   contexto SELinux original de cada entrada** con `chcon -h` agrupado por
   contexto. Esto es crítico: si la copia queda como `shell_data_file`,
   `/system/bin/sh` deja de ser `shell_exec` y se rompen las transiciones de
   dominio (`adb shell` queda en `u:r:adbd:s0`, `cmd -l` vacío, `am` falla).
2. `mount --bind /data/local/tmp/.su_bin_shadow /system/bin` (los bind mounts
   se propagan a los namespaces de las apps; verificado vía
   `/proc/<pid>/root/system/bin/su`). `/system` subyacente no se modifica.
3. Bind mounts extra: `/data/local/xbin/su`, `/data/local/bin/su`,
   `/data/local/sbin/su` → `/data/local/tmp/su`.
4. Los mounts desaparecen en cada reboot y se rehacen en `su_setup.sh`; la
   copia sombra se recrea en `/data/local/tmp`.

No se crean `/system/xbin/su`, `/sbin/su`, `/su/bin/su` ni
`/magisk/.core/bin/su` (requeriría overlay sobre `/system` o `/`).

## Resultados (2026-12-21)

- `root@SM-G990U3`: `uid=0(root) gid=0(root) groups=0(root)
  context=u:r:kernel:s0`, `getenforce` = Permissive,
  `mod_kdp_root ... Live`, `su_setup_ok=1`, `su_ready=1`.
- **Root Checker Basic** (`com.joeykrim.rootcheck` 6.5.12): “Congratulations!
  Root access is properly installed on this device!”
- **Basic Root Checker** (`com.iboalali.basicrootchecker`): “Tu dispositivo
  tiene acceso root” (etiqueta “vía Magisk” por heurística de la app; no hay
  Magisk instalado).
- Auto-root de boot probado: `auto_root start 16:26:09` →
  `daemon started 16:26:34` → `su_setup end 16:26:42` → `AUTO_ROOT_DONE`.

## Compilación

```bash
export ANDROID_NDK="$HOME/Android/Sdk/ndk/android-ndk-r30"
./build.sh
```

Produce `build/su`, `build/poc_capmod` y `build/su_daemon` con el clang de
Android NDK (`aarch64-linux-android34-clang`).

## Limitaciones

- SELinux debe quedar en **Permissive**; no hay `su` funcional en Enforcing
  con este diseño. El daemon corre en `u:r:kernel:s0`.
- Daemon sin allowlist ni gestor de permisos (ver arriba).
- `su` interactivo sin estado persistente entre líneas.
- La copia sombra de 64 MB añade ~26–33 s al final del auto-root (~60–90 s
  desde el arranque); `/system/xbin/su` y `/sbin/su` no existen.
- El daemon no tiene watchdog; si muere, `Run now` no recarga
  `mod_kdp_root` ya cargado (hace falta reiniciar).
- El desinstalador (`scripts/uninstall_all.sh`) incluye la limpieza de
  Sesión 15 (daemon, mount, copia sombra y `su`), pero la desinstalación
  destructiva completa no se ejecutó durante la investigación.
