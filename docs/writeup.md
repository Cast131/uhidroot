# Restableciendo root en un Samsung SM-G990U3 con bootloader bloqueado

## Dos CVE públicos de Wacom, un pivote de credenciales KDP de Samsung y un auto-root en el arranque

## Resumen (Abstract)

Este paper documenta una cadena de root end-to-end para el Samsung Galaxy
S21 FE 5G (SM-G990U3, `r9q`), que corre Android 16 / One UI 8 sobre kernel
5.4.289-qgki, build `G990U3UESOIZK2`, con bootloader bloqueado y un nivel
de parche de seguridad reportado de 2026-11-05. La cadena combina dos
vulnerabilidades públicamente divulgadas de Wacom HID — CVE-2026-98499
(OOB read) y CVE-2026-99491 (use-after-free write) — con un pivote de
credenciales específico de Samsung. Las dos primeras etapas están portadas
a Linux 5.4; la transición final de privilegios usa un módulo externo
pequeño y sin firma que invoca la API legítima de credenciales KDP (EL2)
de Samsung en lugar de intentar falsificar credenciales protegidas. Una
app Android propia (`BootRoot`) re-ejecuta la cadena en cada arranque a
través de Shizuku-Next, produciendo un proceso efímero `uid=0` con todas
las capabilities aproximadamente un minuto después del boot. El dispositivo
permanece con `Knox 0x0`, el bootloader sigue bloqueado y no se modifica
ninguna partición ni archivo de `/system`. SELinux debe estar en
`Permissive` para cargar el módulo y la credencial resultante tiene el
dominio `u:r:kernel:s0`, así que esto no es un root clásico persistente con
`su`; el paper es explícito sobre esos límites.

## 1. Introducción

Los ciclos de firmware de Samsung de 2026 cerraron muchos caminos que
antes hacían accesibles los Galaxy a la comunidad de rooting: bootloader
bloqueado, KASLR activo, CFI y chequeos de integridad estilo RKP,
SELinux en `Enforcing`, y `DEFEX`/`KDP` (Knox Data Protection)
monitoreando credenciales desde EL2. El trabajo comunitario para kernels
más nuevos (KernelSU con parches Samsung KDP-aware,
`Root-My-Galaxy-Payloads`, `S24U-99491-RootTimer` y `ghostlock-a17`)
no encaja directamente en un Galaxy S21 FE con kernel 5.4.

El punto de partida de este trabajo fue un par de vulnerabilidades HID
públicas que afectan al driver Wacom y son alcanzables a través de
`/dev/uhid`: un leak de información (CVE-2026-98499) y una primitiva de
escritura controlada (CVE-2026-99491). Ambas fueron documentadas
públicamente por su autor (`woshigenm`) y aparecen en NVD. La pregunta era
si podían adaptarse a este kernel de vendor más antiguo y, más importante,
si la primitiva de escritura resultante podría cruzar la frontera KDP de
Samsung para obtener un `uid=0` real.

Las contribuciones de este write-up son:

1. Una adaptación a 5.4 del leak CVE-2026-98499, incluido el layout 5.4 de
   `uhid_device` y el cálculo del slide con thunk CFI.
2. Una adaptación a 5.4 de la primitiva de escritura CVE-2026-99491,
   incluidos los offsets 5.4 de `input_dev` y el global real de
   enforcement de SELinux de Samsung.
3. Un pivote de credenciales capability-only. Cambiar directamente
   uid/euid en un `bprm->cred` es rechazado por el chequeo de identidad de
   KDP en EL2 y puede provocar un panic en el dispositivo. Mantener el uid
   en 2000 mientras se fijan solo bits de capabilities sobrevive la
   transición KDP, dando al proceso `CAP_SYS_MODULE` y otras capabilities.
4. Un módulo externo mínimo para 5.4 (`mod_kdp_root`) compilado en macOS
   con NDK clang 21 contra un árbol fuente Samsung 5.4.289, con vermagic
   exacto, CRCs MODVERSIONS reconstruidos desde `kernel.elf` e IDs de tipo
   CFI compatibles verificados contra el kernel del dispositivo.
5. Un camino completo de automatización en el arranque usando el inicio
   por wireless debugging de Shizuku-Next y una app Android pequeña
   (`BootRoot`) que recibe `BOOT_COMPLETED`, inicia un foreground service
   y ejecuta la cadena como usuario `shell`. El resultado es un refresco
   automático en memoria del root en cada arranque.

El resultado es intencionalmente acotado: funciona en este build
específico, deja SELinux en Permissive después de la ejecución y no
provee un daemon `su` persistente ni un dominio `u:r:ksu:s0` sin
Permissive. Esas limitaciones están documentadas en la Sección 11 en lugar
de ocultarse.

## 2. Dispositivo, modelo de amenaza y mitigaciones

### 2.1 El dispositivo

| Elemento | Valor |
|---|---|
| Modelo | Samsung SM-G990U3 (Galaxy S21 FE 5G, `r9q`) |
| SO | Android 16 / One UI 8 |
| Kernel | Linux 5.4.289-qgki-32192773-abG990U3UESOIZK2 |
| Build | `G990U3UESOIZK2` |
| Nivel de parche de seguridad | 2026-11-05 |
| Bootloader | Bloqueado, no se usó ruta de desbloqueo |
| Knox warranty bit | 0x0 (sin cambios por la cadena) |
| SELinux antes de ejecutar | Enforcing |
| SELinux después de ejecutar | Permissive (necesario para cargar el módulo) |
| Escrituras a `/system`/particiones | Ninguna |

El usuario `shell` (uid 2000) accede a `/dev/uhid` (grupo `uhid` 3011) y
al grupo `readtracefs` (3012); `kmem/rss_stat/trigger` es world-writable
y se usa para descubrir credenciales y verificar fiabilidad.
`kptr_restrict` bloquea `/proc/kallsyms`, así que las direcciones de
enlace salen del `kernel.elf` del firmware. `CONFIG_MODULES=y`,
`CONFIG_MODULE_UNLOAD=y`, `CONFIG_MODVERSIONS=y`; `CONFIG_MODULE_SIG`
**no** está configurado; `CONFIG_USER_NS` no está y `/dev/fuse` no está
disponible para shell.

### 2.2 Qué significa "root" en esta cadena

La cadena no flashea una imagen de boot modificada ni instala un sistema
de archivos root persistente. Produce un único proceso `uid=0` con todas
las capabilities de 5.4 (`CapEff=CapPrm=CapBnd=0x0000003fffffffff`), lo
termina tras la verificación y confía en `BootRoot` para re-aplicar la
cadena en el siguiente arranque. Los módulos de kernel (`mod_kdp_root`)
viven solo en memoria y desaparecen al reiniciar. Por eso lo llamamos
**root efímero en memoria con re-aplicación automática**, no root
persistente.

### 2.3 Mapa de mitigaciones

| Mitigación | Estado en el objetivo | Cómo la enfrenta la cadena |
|---|---|---|
| KASLR | Activado | CVE-2026-98499 filtra el thunk CFI de `uhid_device_add_worker` y calcula el slide en runtime |
| CFI_CLANG / LTO | Activado, `.cfi_jt` clásico | La primitiva de escritura no necesita llamadas indirectas; los call sites del módulo usan IDs de tipo coincidentes y wrappers no-CFI para funciones sin thunks |
| SMEP/SMAP/PAN | Activados | Ningún puntero de userspace se ejecuta ni se desreferencia en kernel; el falso `input_dev` vive en heap de kernel (datos de skb) |
| RKP/KDP (EL2) | Activado | Los cambios de identidad son rechazados; la cadena usa una cred capability-only y luego la API legítima `prepare_ro_creds` de Samsung desde un módulo |
| DEFEX | Activado | Tras la instalación KDP, `get_task_creds`/`set_task_creds` sincroniza el estado de credenciales de la tarea |
| SELinux | Enforcing → Permissive | `selinux_capable` deniega `CAP_SYS_MODULE` al dominio shell; la escritura de Sesión 5 cambia el global `selinux_enforcing` antes de `finit_module` |
| MODVERSIONS | Activado, no se envía `Module.symvers` | Los CRCs se reconstruyen desde `__kcrctab` en `kernel.elf` y se validan con genksyms |
| Firma de módulo | No requerida | `CONFIG_MODULE_SIG` no está configurado; el módulo no está firmado |
| `kptr_restrict` / sin kallsyms | Activado | Las direcciones salen de `kernel.elf` más el slide de runtime, o de los parámetros del módulo |
| User namespaces | Desactivados | No se necesitan; la cadena corre como `shell` con acceso a uhid/readtracefs |

## 3. Fase 1 — Divulgación de KASLR y heap: CVE-2026-98499

### 3.1 El bug

`wacom_wac_pen_serial_enforce()` recorre `report->field[i]->maxusage` y
llama a `hid_field_extract()` con un offset de bits
`report_offset + j * report_size`. `maxusage` es el tamaño del array de
usages, no la cantidad de value slots realmente presentes en el reporte
recibido. Un descriptor que declara muchos usages contra `Report Count =
1` hace que el loop lea mucho más allá del buffer del reporte, dentro de
la asignación de `uhid_device`. El fix upstream limita el loop a
`field->report_count` (`9aa237cf66495b2426ddde8532e9b08a0ed83aaa`, stable
`eaa7d29341ef4b91e84ad097562982288a7c376c`). NVD lista CVE-2026-98499 con
CVSS 3.1 8.1 HIGH, publicado el 2026-10-18.

El valor leído se guarda en `wacom_wac->serial[0]` y se emite a userspace
como un evento `EV_MSC/MSC_SERIAL` en el nodo evdev. El leak es read-only;
se usa solo para derrotar KASLR y conocer la base del heap.

### 3.2 Llegar a Wacom desde `/dev/uhid`

El exploit crea un dispositivo HID virtual mediante la ABI de escritura de
`/dev/uhid` (`UHID_CREATE2` con un descriptor de reporte arbitrario, luego
`UHID_INPUT2`). El descriptor debe cumplir tres condiciones de runtime:

- una colección de aplicación `HID_DG_PEN` (`0x0D0002`),
- una colección física `HID_DG_STYLUS` (`0x0D0020`),
- un usage `HID_DG_TOOLSERIALNUMBER` (`0x0D005B`), que activa
  `WACOM_QUIRK_TOOLSERIAL` y mapea el valor serial a `MSC_SERIAL`,
- items `Usage Minimum`/`Usage Maximum` de 2 bytes (`0x1A`/`0x2A`); las
  variantes de 1 byte truncan silenciosamente la lista de usages.

El dispositivo coincide con `wacom_features_HID_ANY_ID` con `BUS_USB`,
vendor `0x056a`, product `0x0001`. No hace falta hardware HID físico.

### 3.3 Layout y offsets de 5.4

El PoC upstream apuntaba a un kernel de vendor 6.12 donde `uhid_device`
mide 9248 bytes y `input2.data` está en el offset 86
(`uhid + 88 + 4*idx`). En este kernel 5.4 el layout del objeto es más
pequeño:

- `sizeof(struct uhid_device)` es 9232 bytes (`kmalloc` order-2 / 16 KB).
- `input_buf` / `input2.data` está en `uhid + 0x40` / `uhid + 0x46`, así
  que la palabra de 32 bits filtrada para el índice de usage `idx` está en
  `uhid + 72 + 4*idx`.
- `waitq.head.next` está en `uhid + 0x1168` (4456), dando los índices
  **1096** (bajo) y **1097** (alto).
- `worker.func` está en `uhid + 0x23f8` (9208), dando los índices **2284**
  (bajo) y **2285** (alto).

Estos offsets se confirmaron contra el desensamblado de `uhid_char_open`,
`uhid_dev_create2` y `uhid_char_write` en `kernel.elf` (ver
`analysis/uhid_worker_offset.txt`).

### 3.4 Descriptor y cálculo del slide

El reporte declara un rango de usages que empieza en `0x0100`, seguido del
usage ToolSerial en el índice `N`; el campo tiene `Report Size = 32` y
`Report Count = 1`. El loop vulnerable alcanza `j = N`, así que el offset
de extracción es `8 + N*32` bits desde `raw_data + 1`:

```
byte offset from raw_data+1 = (8 + N*32) / 8
address in uhid_device       = 70 (input2.data) + 1 + byte offset
                             = uhid + 72 + 4*N
```

Leer `N = 1096/1097` da `waitq.head.next`, desde donde la base de
`uhid_device` es `value - 0x1168`. Leer `N = 2284/2285` da
`worker.func`. Con `CONFIG_CFI_CLANG`, `INIT_WORK()` almacena el thunk de
la jump table CFI (`uhid_device_add_worker.cfi_jt`, en tiempo de enlace
`0xffffffc0117c3c94`), no la función real en `0xffffffc010e928cc`. Por
lo tanto el slide se calcula contra el thunk:

```
slide = leaked_worker_func - 0xffffffc0117c3c94
```

A diferencia del ejemplo 6.12, el slide está alineado a 4 KB en lugar de
2 MB, porque el objetivo de comparación es el thunk CFI. En el primer port
exitoso, el valor filtrado fue `0xffffffc01181bc94`, dando
`slide = 0x58000`. El PoC valida que el puntero de heap filtrado tiene la
forma de kernel (`value >> 48 == 0xffff`), que `uhid_device` está alineado
a página y que el slide está alineado a 4 KB (ver
`analysis/logs/poc_leak_5.4_retry_20261219-150713.txt`).

En 5.4–6.12, `INIT_WORK()` almacena el thunk CFI, no la función real
`uhid_device_add_worker` (`0xffffffc010e928cc`); por eso el chequeo que
comparaba el slide contra la función real y lo marcaba como "no alineado
a 2 MB" era una pista falsa. El invariante correcto es el slide alineado
a 4 KB contra el thunk CFI.

## 4. Fase 2 — Escritura arbitraria de 8 bytes: CVE-2026-99491

### 4.1 La use-after-free

El driver Wacom cachea el `input_dev` táctil hermano en
`wacom_wac->shared->touch_input`. Quitar el hermano libera ese `input_dev`
sin limpiar el puntero cacheado; el dispositivo pad superviviente todavía
puede entregar reportes al objeto liberado mediante
`wacom_wac_pad_event()` → `input_report_switch()`. Con `/dev/uhid`, el
usuario shell controla tanto la eliminación del hermano como los reportes
del pad. El fix usa RCU alrededor de `touch_input` y llama a
`synchronize_rcu()` antes de liberar
(`ef32877368a7013c060ef6bd03a30b6da2fe0c41`; backport 6.12
`1178927ffa54a1f9e52fa4e5974862023237fce6`). NVD publicó CVE-2026-99491
el 2026-11-19.

### 4.2 Reclamando el `input_dev` liberado

El objeto liberado está en `kmalloc-2k` (`sizeof(struct input_dev) = 1576`).
El PoC abre 24 pares `socketpair(AF_UNIX)`, agranda sus buffers y escribe
payloads de 1664 bytes para que los datos de skb reclamen el slot liberado.
El spray se reparte entre CPUs y en el tiempo (por defecto 4096 escrituras
durante ~300 ms) porque el `kfree` real puede retrasarse hasta que el
lector de input cierre el nodo evdev. El payload es un `input_dev` falso
con puntero `vals` controlado y bitmaps controlados pero sin punteros a
función, así que el camino posterior del reporte no requiere llamadas
indirectas y el CFI clásico nunca corre.

### 4.3 Las dos escrituras de ocho bytes

El reporte MUTE del pad superviviente llega a `input_event()` y luego a
`input_handle_event()`. Según el estado manipulado, se pueden producir dos
tipos de escrituras de ocho bytes en la dirección arbitraria `vals`:

- **Palabra de switch**: `EV_SW`, `SW_MUTE_DEVICE`, valor 0 — bytes
  `05 00 0e 00 00 00 00 00`. Se usa para una palabra controlada no nula
  (por ejemplo, palabras de capabilities).
- **Palabra cero de SYN**: con el bit de estado de `sw[]` inline dejado
  en cero, el evento de switch se descarta y el `EV_SYN/SYN_REPORT` de
  `input_sync()` escribe ocho ceros limpios en `vals[0]`.

En 5.4 los offsets de `input_dev` difieren de la referencia 5.15:

| Campo | Offset 5.4 | Notas |
|---|---:|---|
| `evbit` | 40 (0x28) | igual que 5.15 |
| `swbit` | 200 (0xc8) | igual |
| `sw[]` | 464 (0x1d0) | igual |
| `event` | 496 (0x1f0) | igual |
| `grab` | 504 (0x1f8) | igual |
| `event_lock` | 512 (0x200) | igual |
| `num_vals` | **1512 (0x5e8)** | 8 bytes menos que 5.15 |
| `max_vals` | **1516 (0x5ec)** | |
| `vals` | **1520 (0x5f0)** | puntero objetivo |

El puntero `vals` es el objetivo de la escritura arbitraria. `grab` está
en cero, así que el evento SYN es inocuo.

### 4.4 Eligiendo el objetivo SELinux

La cadena 99491 original corrompía un `avc_node` para dar vuelta una
decisión cacheada de `setenforce`, y el EXP 5.15 original también conoce
`selinux_state`. En este build Samsung 5.4, `avc_denied()` y
`sel_write_enforce()` consultan en realidad un global separado:

- `selinux_enforcing @ 0xffffffc013449414` (runtime
  `0xffffffc013449414 + slide`), no `selinux_state + 1`.
- `enforcing_setup` escribe `0x13449418` y `0x13449414`; `avc_denied`
  carga desde `x11 + 0x414` con `x11=0x13449000` y devuelve permissive
  cuando es cero.

El primer intento contra `selinux_state + 1` dejó `getenforce` en
Enforcing. Cambiar el objetivo al global `selinux_enforcing` hizo que
`getenforce` pasara de `Enforcing` a `Permissive` y que
`/sys/fs/selinux/enforce` cambiara de 1 a 0, sin panic ni reinicio
(`analysis/logs/poc_write_5.4_selinux_global_retry_20261219-151613.txt`).

La primitiva de escritura es probabilística: los fallos de reclaim pueden
reintentarse de forma segura o, en el peor caso, golpear un objeto no
relacionado y provocar panic. La implementación relee marcadores en el
objeto falso (un marcador de estado de switch y un marcador SYN) y
reintenta hasta observar el reclaim (`sw=1 nv=1` / `syn_reclaim>0`). El
script de arranque también añade timeouts de sondeo evdev de 9 segundos y
reintentos para tolerar la carga pesada del sistema durante el arranque
temprano.

## 5. KDP, DEFEX y el pivote capability-only

### 5.1 Por qué falla escribir una credencial normal

`commit_creds` no instala el `struct cred` normal de `prepare_creds()`.
Si `kdp_cred_enable` (`0xffffffc0126c1df8`) es distinto de cero,
`commit_creds`, `copy_creds` y `override_creds` llaman a
`prepare_ro_creds()` y guardan una credencial KDP read-only en
`task->cred` / `task->real_cred`. Vive en `cred_jar_ro`, con `tsec_jar` y
`usecnt_jar` separados, protegidos en EL2 con `fastuh_call`.
`kdp_assign_pgd` (`0xffffffc010f53c28`) registra la tabla de páginas de la
tarea en EL2; una inconsistencia (`bp_task`, `bp_pgd`, `security`,
`usecnt`) dispara `KDP CRED PROTECTION VIOLATION`.

Se confirmaron dos consecuencias prácticas:

1. Escribir euid/uid a cero dentro de `bprm->cred` antes del commit es
   rechazado por el chequeo de identidad de EL2, y en el build 5.4 probado
   un intento de doble lease para hacerlo terminó en un panic de kernel y
   reinicio. Tras ese panic el experimento se detuvo y no se reintentó.
2. La única identidad que la transición KDP acepta desde un llamador no
   root es aquella en la que la identidad no se escala con la escritura;
   las capabilities sí se pueden añadir sin cambiar
   uid/gid/euid/egid.

### 5.2 `bprm->cred` capability-only

`poc_capmod` (derivado de `caponly.c`) detiene un `execve` en
`de_thread()` usando `ptrace(PTRACE_O_TRACEEXIT)` sobre el líder del
thread-group y un hilo no líder que hace `execve`. En ese punto
`bprm->cred` ya pasó por `prepare_exec_creds()` y `cap_bprm_set_creds()`
pero todavía no corrieron `install_exec_creds()`/`commit_creds()`. El leak
de tracefs identifica la asignación de `bprm->cred` (call site
`prepare_creds`, bits bajos 21 `0x188d74` con slide `0x58000`,
`bytes_req=0xa8`). La escritura UAF luego cambia solo las palabras de
capabilities:

- tres palabras fijas solapadas en `+0x36`, `+0x3a`, `+0x3e` producen
  `CapEff = 0x0005000e0005000e` y `CapBnd = 0x000000000000000e`
  (las capabilities incluyen `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`,
  `CAP_FOWNER`, `CAP_SYS_MODULE`, `CAP_SYS_CHROOT`, `CAP_MAC_ADMIN`,
  `CAP_SYSLOG`, `CAP_WAKE_ALARM`);
- uid/gid/suid/sgid/euid/egid/fsuid/fsgid permanecen en 2000.

Como la identidad no cambia, KDP acepta la credencial commiteada y el hijo
sobrevive con `uid=2000` pero con `CAP_SYS_MODULE` y las otras
capabilities. La salida de la prueba está en
`analysis/logs/poc_caponly_write_20261219-172257.txt`. El `CapEff` del
hijo fue `0x0005000e0005000e`, `CapBnd` `0x0e`, y no hubo panic ni
reinicio.

Este es el pivote que hace posible el resto de la cadena desde el dominio
`shell`: `CAP_SYS_MODULE` está ahora disponible para un hijo in-process,
aunque su uid siga siendo 2000.

### 5.3 Cargando el módulo KDP y sincronizando DEFEX

Cargar un módulo sin firma desde el dominio `shell` es denegado por el
hook `capable` de SELinux incluso cuando `CAP_SYS_MODULE` está presente:
`finit_module` devuelve `EPERM`. La cadena primero cambia
`selinux_enforcing` a cero con `poc_write_5.4` (Sección 4), y luego carga
`mod_kdp_root.ko` desde el hijo capability-only. El módulo recibe las
direcciones de runtime como parámetros de módulo (`prepare_ro_creds`,
`kdp_assign_pgd`, `put_cred`, `get_task_creds`, `set_task_creds`, más
`real_cred_off=0x800` y `cred_off=0x808`).

`mod_kdp_root` imita el diseño KernelSU Samsung KDP sin ser un build de
KernelSU:

1. `init_module` corre en el hijo objetivo, guarda `current` y la
   credencial antigua, encola un work item en `system_wq` y espera.
2. El worker corre en un kworker root (`current_euid() == 0`). Llama a
   `prepare_creds()` para crear una credencial root escribible, luego
   `prepare_ro_creds(rw, 0, target)` para pedirle a EL2 la credencial KDP
   read-only ligada al objetivo.
3. Actualiza `target->real_cred` / `target->cred` en los offsets 0x800/0x808,
   ajusta `user->processes` cuando cambia el usuario, llama a
   `kdp_assign_pgd(target)`, aborta la credencial temporal y libera la
   credencial antigua dos veces.
4. De vuelta en el objetivo, llama a `get_task_creds(target, ...)` y
   `set_task_creds(target, 1, 1, 1, flags)` — los valores centinela usados
   por `ksu_samsung_defex_sync_current()` — para que DEFEX PED observe la
   nueva identidad root en lugar de matar el process group en el siguiente
   syscall.

Sin la sincronización DEFEX, el módulo cargaba y el hijo moría antes de
imprimir salida (el padre veía SIGPIPE); con ella, el hijo pasó a
`uid=0 euid=0`, `CapEff=CapPrm=CapBnd=0x0000003fffffffff`, y salió 0 sin
panic (`analysis/logs/poc_kdp_root_v2_20261219-182055.txt`).

Las llamadas a `prepare_ro_creds`, `kdp_assign_pgd`, `put_cred`,
`get_task_creds` y `set_task_creds` se hacen mediante wrappers
`__attribute__((no_sanitize("cfi")))` que fuerzan un `blr` real. Esas
funciones del kernel no tienen thunk `.cfi_jt` porque el kernel no las
llama indirectamente. Los wrappers evitan un mismatch de tipo en
`__cfi_slowpath` conservando el prólogo/epílogo correcto del shadow call
stack.

### 5.4 ¿Y usermode-helper o KernelSU?

Se investigaron dos alternativas y se descartaron:

- **Forjar usermode-helper**: `ghostlock-a17` y
  `Root-My-Galaxy-Payloads` forjan `work_struct` + `subprocess_info` para
  llamar a `call_usermodehelper_exec_work`. Requiere escrituras
  arbitrarias de punteros y/o recorrer la workqueue; la primitiva 99491
  solo escribe 8 bytes con un valor restringido. Además
  `CONFIG_STATIC_USERMODEHELPER=y` fija el path a un inexistente
  `/system/bin/umh/usermode-helper-replica`, y
  `call_usermodehelper_exec` aplica DEFEX.
- **KernelSU 5.4**: `Root-My-Galaxy-Payloads` trae builds para 5.10,
  5.15, 6.1 y 6.6, no 5.4; la KMI no es portable y un build 5.4
  requeriría el mismo trabajo de source/vermagic/CRC. El módulo KDP
  mínimo era un paso más pequeño y fiable.

El diseño final es un módulo KDP pequeño y task-scoped, no KernelSU completo.

## 6. Compilando un módulo 5.4 en macOS

### 6.1 Árbol de fuentes

El portal opensource de Samsung bloquea `curl` simple con Cloudflare,
pero la subida está replicada en Archive.org: `SM-G990B_16_Opensource.zip`
(árbol Linux 5.4.289, defconfig `r9q`) más
`G990U3_OIZK2_combined.zip` (delta de 49 archivos para OIZK2). Se usó el
`/proc/config.gz` del dispositivo tras `olddefconfig`; solo diferían
algunos `CONFIG_*` y sondas del compilador. No se redistribuye source ni
firmware de Samsung.

### 6.2 Portabilidad del host macOS

El build se ejecutó en una Mac Intel con Android NDK r30 clang 21 y un
wrapper de target aarch64 Linux. Las herramientas de host (`modpost`,
`kconfig`, etc.) se compilaron con Apple clang del host. Fueron necesarios
varios shims pequeños de compatibilidad: wrappers generados de `asm/*`
para cabeceras `asm-generic` ausentes, un `elf.h` autocontenido armado con
cabeceras del NDK, omitir `extract-cert` (sin OpenSSL y sin firma de
módulos), deshabilitar `CONFIG_HEADERS_INSTALL` porque el `sed` de BSD
falla en `headers_install`, y un rename de `uuid_t` por la colisión con
`sys/types.h` de macOS en `file2alias.c`. Estos cambios afectan solo al
árbol de build local.

### 6.3 Vermagic, MODVERSIONS y CFI

El kernel del dispositivo espera exactamente:

```
5.4.289-qgki-32192773-abG990U3UESOIZK2 SMP preempt mod_unload modversions aarch64
```

Esto se fijó mediante los archivos generados `kernel.release`/
`utsrelease.h`, no parcheando `.modinfo` a mano (aunque `.modinfo` es una
sección de cadenas separadas por NUL y se puede parchear si hace falta).

El source drop de Samsung no trae `Module.symvers`. Los CRCs se
reconstruyeron desde el `kernel.elf` del dispositivo: localizar las
entradas `__ksymtab_<symbol>` en kallsyms (entradas de 24 bytes, orden
alfabético), calcular el índice correspondiente en `__kcrctab` y leer el
CRC de 32 bits. El resultado se validó con `genksyms` compilando
`kernel/module.o` y `kernel/printk/printk.o`; por ejemplo `module_layout`
es `0xd7250e17` y `printk` es `0xc5850110`, coincidiendo con la tabla
extraída. La sección `__versions` del módulo contiene los CRCs requeridos.

CFI se verificó empíricamente en lugar de asumirse. El kernel del
dispositivo se compiló con clang 11 y el módulo con clang 21, pero los
hashes de tipo CFI de 64 bits para los tipos usados aquí coinciden:

- `int (void)` module init (`FivE`): `0x02b3a43e29242445`
- `work_func_t`: `0xaaf461adca6539ec`

El `__cfi_check` del módulo contiene ambos IDs de tipo y mapea `init_module`
y `kdp_worker` correctamente. Como las funciones auxiliares KDP no tienen
thunks CFI, se usan los wrappers no-sanitize descritos en la Sección 5.3.

### 6.4 Stack protector y offsets de estructuras

El kernel del dispositivo se produjo con clang 11 y no activa
`CONFIG_STACKPROTECTOR_PER_TASK`; usa el canario global
`__stack_chk_guard`. `olddefconfig` en el árbol más nuevo activó el stack
protector per-task, que emitiría `-mstack-protector-guard=sysreg` y
produciría un módulo que no coincide con el layout de stack del
dispositivo. El bloque per-task se deshabilitó localmente en
`arch/arm64/Makefile` para el build del módulo, así que el módulo usa el
canario global.

`struct cred` se verificó con chequeos `BUILD_BUG_ON` (`uid@0x04`,
`euid@0x14`, `cap_effective@0x38`, `security@0x78`, `user@0x80`,
`user_ns@0x88`, `group_info@0x90`, `sizeof=0xa8`). Los offsets de
`task_struct` para `real_cred`/`cred` son 0x800/0x808, verificados en el
desensamblado de `commit_creds` en `kernel.elf`.

## 7. Automatización en el arranque

### 7.1 Dónde tiene que ejecutarse la cadena

El exploit debe abrir `/dev/uhid` y leer/escribir tracefs, lo que requiere
los grupos suplementarios del usuario `shell` (`uhid`, `readtracefs`) y el
dominio SELinux `shell`. Una `untrusted_app` común no puede. Después de un
reinicio SELinux está en Enforcing, así que la cadena también debe
empezar ejecutando `poc_write_5.4` para poner `selinux_enforcing=0`. Esa
escritura es en sí una primitiva de CVE y necesita el mismo contexto
shell.

El dispositivo no tiene el paquete `com.sdet.fotaagent`, así que el
camino de inicio por system UID de Samsung de Shizuku-Next no está
disponible. Por lo tanto, la automatización tiene dos actores:

1. **Shizuku-Next** (`moe.shizuku.privileged.api`, v14.0.46-next) corre
   como usuario shell. Está configurado con el método de inicio por
   wireless debugging integrado, una autorización de dispositivo guardada,
   start-on-boot activado y el watchdog activado. En el arranque vuelve a
   habilitar wireless debugging e inicia `shizuku_server` (uid 2000) sin
   necesidad de un host.
2. **BootRoot** (`dev.local.bootroot`) es una app Android pequeña que
   recibe `BOOT_COMPLETED`. Como un broadcast receiver de larga duración
   es matado por el timeout de broadcast de Android, inmediatamente inicia
   un foreground service `specialUse` (`BootService`). El service espera
   al binder de Shizuku, reintenta `checkSelfPermission()` para evitar la
   carrera de attach del provider (`Not an attached client`) e invoca
   `/data/local/tmp/auto_root_cmd.sh` mediante `Shizuku.newProcess`.

### 7.2 Notas de configuración de Shizuku-Next

El camino GUI de wireless debugging activa el switch en Developer options
y acepta "Allow always on this network"; escribir `adb_wifi_enabled`
directamente desde shell puede ser revertido por el sistema. El helper de
Shizuku-Next escanea Settings buscando etiquetas en inglés ("Wireless
debugging", "Pair device with pairing code"); en un dispositivo en
español, poner `com.android.settings` en `en-US` con
`cmd locale set-app-locales` permite completar el helper, y luego se
puede resetear el locale per-app. La autorización guardada permite los
arranques posteriores sin intervención.

### 7.3 El script de arranque

`/data/local/tmp/auto_root_cmd.sh` redirige toda la salida a
`/sdcard/auto_root_log.txt` y realiza:

1. Espera hasta 20 segundos a que la load average del arranque baje de 15.
2. Hasta cinco intentos de `poc_write_5.4 --selinux-only
   --enforcing-global --spray 4096 --spread 300`, comprobando
   `getenforce == Permissive` después de cada intento.
3. Hasta tres intentos de `poc_capmod --write-caps
   --load-kdp-root /data/local/tmp/mod_kdp_root.ko --shell-cmd 'id;
   getenforce; sed -n "/^Uid:/p;/^Gid:/p;/^Cap/p" /proc/self/status; echo
   AUTO_ROOT_DONE'`, deteniéndose cuando `/proc/modules` muestra
   `mod_kdp_root`.

El timeout de sondeo evdev de 9 segundos y los reintentos se añadieron
después de que las pruebas de arranque temprano fallaran con
`no evdev node for anchor index 2285` mientras el sistema estaba bajo
carga pesada de boot; el timeout original de 3 segundos era demasiado
corto.

### 7.4 Tiempos, fiabilidad y fallos observados

Las ejecuciones exitosas de arranque registraron:

- `boot_completed` 20:09:30 → `auto_root end` 20:10:24 (unos 54 s)
- `boot_completed` 20:24:53 → `auto_root end` 20:25:56 (unos 63 s)
- `boot_completed` 20:51:35 → `auto_root end` 20:52:27 (unos 52 s)

El log termina con `uid=0(root)`, `Permissive`, capabilities completas y
`AUTO_ROOT_DONE` (`analysis/logs/s13_test_final_auto_root_log.txt`). Un
"Run now" manual desde un estado limpio en Enforcing tardó unos 32
segundos cuando la carga era baja; la UI muestra un loading indicator
Material 3 Expressive mientras corre.

Los fallos encontrados y corregidos durante el camino merecen registrarse:

- **Timeout evdev corto**: `poc_write_5.4` y `poc_capmod` usaban
  originalmente una espera de 3 segundos para que el probe de Wacom
  creara un nodo evdev; bajo carga de arranque el nodo aparecía más tarde,
  produciendo `KASLR leak failed`. Ambos se recompilaron con timeouts de
  9 segundos y el script reintenta.
- **Timeout de broadcast**: un receiver temprano de BootRoot esperaba en
  `goAsync()` toda la cadena; el timeout de Android mataba al cliente y
  Shizuku cortaba el proceso remoto. Pasar a un foreground service
  corrigió la vida del proceso.
- **Crash de instalación incremental**: el APK instalado con el camino
  incremental por defecto de ADB rompía `system_server` (`Failure calling
  service package: Broken pipe`); `adb install --no-incremental -r` es
  fiable.
- **BOOT_COMPLETED diferido tras force-stop**: en Android 16, relanzar una
  app tras `adb force-stop` entrega el broadcast pendiente e inicia
  `BootService` incluso al abrir la Activity manualmente. Es
  comportamiento del sistema, no un fallo de UI.

### 7.5 UI de BootRoot

La app manager se reconstruyó con Gradle 8.14 y Material Components
1.14.0 usando
`Theme.Material3Expressive.DynamicColors.DayNight.NoActionBar`. La UI
incluye una tarjeta de estado (Shizuku corriendo/detenido, auto-root
activado/desactivado, último resultado), un `MaterialSwitch` grande para
`Auto-root on boot`, botones pill Run now / View log / Uninstall
everything, un loading indicator de Material, un diálogo de log
scrollable con Copy, Snackbars, un banner de "Shizuku not running" con un
botón Open Shizuku, y animaciones spring. El switch se guarda en
SharedPreferences privadas de la app; el service de arranque lo lee antes
de correr. El color dinámico funciona con el tema
`DynamicColors` de Material; en el dispositivo Samsung de prueba hubo que
refrescar la paleta del sistema mediante los ajustes de paleta de color de
Samsung antes de que la paleta dinámica de la app cambiara de
azul/lavanda a naranja/dorado.

## 8. Sesión 15 — `su` funcional y Root Checker

### 8.1 El problema

Hasta Sesión 14 la cadena producía un proceso `uid=0` efímero que ejecutaba
un comando de verificación y moría; no había binario `su` ni proceso root
persistente. Apps como Root Checker Basic buscan un ejecutable `su` en rutas
conocidas (`/system/bin/su`, `/system/xbin/su`, `/sbin/su`, `/su/bin/su`,
`/magisk/.core/bin/su`, etc.) y prueban a ejecutarlo (`su -c id` o un `su`
interactivo). En este dispositivo `/system` y `/` son read-only y
`/system/xbin`, `/sbin`, `/su` y `/magisk` no existen, así que no se podían
crear esos archivos de forma persistente.

### 8.2 Daemon en memoria, cliente y mounts

La solución tiene tres piezas:

1. **Daemon `su` integrado en `poc_capmod` (`--su-daemon`)**: tras cargar
   `mod_kdp_root`, el hijo root hace `fork()` en proceso y el hijo se
   convierte en daemon (`setsid`, stdio a `/dev/null`, `prctl` nombre
   `su_daemon`), evitando ejecutar un binario desde `/data/local/tmp` como
   root (DEFEX lo mata con `Safeplace violation`, código 137). Escucha en
   AF_UNIX `/data/local/tmp/su.sock` (0666), guarda PID en
   `/data/local/tmp/su_daemon.pid` y registra `SO_PEERCRED` y comando en
   `/data/local/tmp/su.log`. Protocolo: petición con longitud big-endian +
   comando; respuesta con longitudes de stdout y stderr, exit status y ambos
   flujos separados. Ejecuta `/system/bin/sh -c CMD` por comando.
2. **Cliente `/data/local/tmp/su`**: soporta `su -c "cmd"` e interactivo
   línea a línea; escribe stdout/stderr separados y devuelve el exit code.
   Si una línea interactiva empieza por `exec `, sale tras la respuesta.
3. **Bind mounts sin tocar `/system`**: `su_setup.sh` copia `/system/bin`
   (~64 MB) a `/data/local/tmp/.su_bin_shadow`, añade `su`, preserva los
   contextos SELinux originales de todas las entradas (`chcon -h` agrupado
   por contexto) y hace `mount --bind` de la copia sobre `/system/bin`, con
   lo que aparece `/system/bin/su` y el resto de binarios mantiene sus
   transiciones de dominio (`shell_exec`, `toolbox_exec`, etc.). También
   monta `/data/local/xbin/su`, `/data/local/bin/su` y
   `/data/local/sbin/su`. Los mounts se propagan a los namespaces de las
   apps y desaparecen en cada reboot; se recrean en cada boot. No se crean
   `/system/xbin/su` ni `/sbin/su` (requeriría overlay sobre `/system` o
   `/`; overlayfs devolvió `EINVAL` en las pruebas).

### 8.3 Compatibilidad con los checkers

Root Checker Basic (`com.joeykrim.rootcheck` 6.5.12) ejecuta `su` de forma
interactiva, escribe `exec id\n` en stdin sin cerrar el pipe y lee líneas
de stdout. Una shell real reemplaza el proceso con `id` y termina; nuestro
cliente sale tras procesar una línea `exec ...`, evitando “Second attempt:
No response from this device”.

Basic Root Checker (`com.iboalali.basicrootchecker`, libsu) escribe un
comando con centinela UUID en stdout y stderr
(`echo <UUID>; echo <UUID> >&2; echo $__RET`). El daemon devuelve stdout y
stderr separados y el cliente los escribe en sus descriptores; si se
fusionan, el hilo de stderr de libsu nunca recibe el UUID y la app se queda
en “Comprobando root…”.

### 8.4 Resultado y límites

Tras el auto-root de boot (probado 2026-12-21: `auto_root start 16:26:09`
→ daemon `16:26:34` → setup `16:26:42` → `AUTO_ROOT_DONE`), `getenforce` es
Permissive, `mod_kdp_root` está cargado, `/system/bin/su -c id` devuelve
`uid=0(root) ... context=u:r:kernel:s0`, y ambos checkers confirman root:
Root Checker Basic muestra “Congratulations! Root access is properly
installed on this device!” y Basic Root Checker “Tu dispositivo tiene acceso
root” (etiqueta “vía Magisk” por heurística de la app; no hay Magisk).

Limitaciones: el daemon acepta cualquier cliente local (solo registra
uid/pid/comando; sin allowlist), `su` interactivo no conserva `cd` ni
variables entre líneas, la copia sombra añade ~26–33 s al auto-root, se
requiere SELinux Permissive, y el daemon no tiene watchdog ni sobrevive al
reboot. `scripts/uninstall_all.sh` incluye ahora la limpieza del daemon,
mounts, copia sombra y `su`, validada con `sh -n` pero no ejecutada de forma
destructiva.

## 9. Sesión 17 — Automatización PC (PC automation)

Hasta Sesión 16 la cadena se ejecutaba manualmente con `adb`, scripts y
binarios dispersos. Sesión 17 añade `pc-root-tool/root.py` (Python 3.8+,
solo biblioteca estándar), que automatiza la cadena completa desde un
dispositivo recién reiniciado (`Enforcing`, sin `mod_kdp_root`, sin daemon
`su`, sin bind mounts) y verifica cada paso antes de continuar.

### 9.1 Diseño del script

- **Detección y preflight**: `adb devices -l`, `--serial` o autodetección
  (si hay varios dispositivos, único USB o pide `--serial`). Comprueba
  `ro.build.fingerprint` (contiene `G990U3UESOIZK2`), parche
  `2026-11-05` y estado limpio; si no coincide pregunta o falla salvo
  `--force`.
- **Payloads consolidados** en `pc-root-tool/payloads/`: `poc_leak_5.4`,
  `poc_write_5.4`, `poc_capmod --su-daemon`, `mod_kdp_root.ko`, `su`,
  `su_setup.sh` y `auto_root_cmd.sh`. Los ELF y el `.ko` se limpiaron con
  `llvm-strip --strip-debug` para eliminar rutas locales de compilación y
  se verificó que no contienen PII; el `.ko` conserva su vermagic exacto.
  El push a `/data/local/tmp` valida SHA-256 (fallback a tamaño), tiene
  máximo 2 intentos y espera reconexión si el dispositivo se desconecta.
- **Step 3**: `poc_write_5.4 --selinux-only --enforcing-global --spray 4096
  --spread 300`; el slide KASLR se recalcula en runtime. Verifica `rc=0`,
  `UAF write dispatched` y `getenforce` = `Permissive`.
- **Step 4**: `poc_capmod --write-caps --load-kdp-root
  /data/local/tmp/mod_kdp_root.ko --su-daemon` (timeout 60 s). Verifica
  `finit_module(...): ret=0`, `after mod: child uid=0`, `su daemon:
  started`, `mod_kdp_root` en `/proc/modules` y `su_daemon.pid`.
- **Step 5**: ejecuta como root `/data/local/tmp/su -c "/system/bin/sh
  /data/local/tmp/su_setup.sh"` mediante el daemon; verifica
  `su_setup_ok=1`, `bind /system/bin rc=0`, `/system/bin/su` y socket.
- **Step 6**: `/data/local/tmp/su -c id` y `/system/bin/su -c id` deben
  contener `uid=0`; `getenforce` debe ser `Permissive`.
- **Step 7 (opcional)**: si están instaladas, lanza Root Checker Basic
  (joeykrim) y Basic Root Checker (iboalali) con `uiautomator dump` +
  `input tap`, pulsa verificar/solicitar acceso y espera el veredicto
  (`PASS`/`FAIL`/`UNKNOWN`). `--skip-verify-checker` lo omite. Un fallo de
  automatización de UI se marca `WARN` sin invalidar la verificación
  principal del paso 6.
- **Subcomandos**: `doctor` (diagnóstico read-only: `adb devices`, props,
  `getenforce`, `/data/local/tmp`, módulos, `/system/bin/su`, procesos);
  `cleanup` (desmonta bind mounts, borra copia sombra/payloads/daemon;
  requiere reboot para limpiar módulo/credenciales/Permissive). Flags:
  `--dry-run`, `--verbose`, `--force`, `--adb-path`, `--skip-verify-checker`.
- **Robustez**: timeout 30 s por defecto y 60 s para `finit_module`/setup;
  sin reintentos en pasos no idempotentes; al primer fallo guarda log en
  `pc-root-tool/logs/root_YYYYMMDD_HHMMSS.log`, imprime estado final y sale
  con código 1. Los logs redactan el serial (`-s <serial>`) y no usan rutas
  locales. Salida ANSI si TTY, plana si pipe; exit 0 con `ROOT OK`.

### 9.2 Prueba en dispositivo real

Para partir de estado limpio se desactivó temporalmente el toggle de
BootRoot (`auto_root_enabled=false`), se reinició y se verificó `getenforce`
= `Enforcing`, ausencia de `mod_kdp_root` y de `/system/bin/su`. La
ejecución `python3 root.py --serial <serial> --verbose` (serial redactado
en logs) pasó los pasos 1–7: `write_selinux_rc=0, enforce=Permissive`,
`finit_module ret=0`, `child uid=0`, `su_setup_ok=1`, `uid=0` por ambas
rutas de `su`, y `joeykrim=PASS, iboalali=PASS`; salida `ROOT OK`, exit 0,
~31 s desde el inicio del script. Estado final: Permissive, `mod_kdp_root`
Live, daemon `su` activo, `/system/bin/su` y bind mounts presentes; el
toggle de BootRoot se restauró a `true` después del test.

### 9.3 Limitaciones

- Mismas dependencias que la cadena manual (KDP/DEFEX, CVEs sin parchear) y
  mismo resultado: SELinux Permissive; no funciona en un build parcheado.
- Requiere dispositivo limpio, depuración USB activada y pantalla
  desbloqueada. Si ya hay módulo/daemon/mounts activos, avisa y se detiene
  salvo `--force` (que no limpia el estado).
- La automatización de Root Checker depende de la versión/idioma/resolución
  de la app; es best-effort y puede quedar en `WARN`/`SKIP` (el paso 6 ya
  verificó `uid=0`).
- `cleanup` no desinstala BootRoot ni Shizuku-Next y, sin `su` disponible,
  no puede desmontar la copia sombra root-owned; el reboot limpia módulo,
  daemon, mounts y Permissive.
- Los payloads incluidos en el repo público son específicos de SM-G990U3
  `G990U3UESOIZK2` / kernel 5.4.289-qgki (excepción documentada a la regla
  de no publicar binarios).

## 10. Sesión 18 — UI de escritorio (Desktop UI)

Sesión 17 dejó `root.py` como herramienta de línea de comandos. Sesión 18
añade una GUI de escritorio (`pc-root-tool/gui/`) con CustomTkinter y
empaquetado PyInstaller para que el flujo completo pueda ejecutarse sin
recordar flags de ADB, manteniendo la regla de que la GUI **no reescribe
`root.py`**: lo llama como subproceso.

### 10.1 Diseño de la interfaz

La UI usa tema oscuro estilo Material 3 Expressive (`theme.py`: paleta,
tipografía, radios y espaciado) y una ventana redimensionable de 900×700
(mínimo 700×550) titulada `uhidroot — SM-G990U3 Root Tool`:

- **StatusCard** (`widgets.py`): indicador ● verde/amarillo/rojo/azul,
  título de estado, serial redactado por defecto (`REDACTED`; `--show-serial`
  lo muestra), fingerprint, parche y SELinux, además de **Refrescar**.
  Los datos salen de `root.py doctor`; el estado se clasifica como limpio
  (`Enforcing`, sin `mod_kdp_root` ni `/system/bin/su`), rooteado
  (`Permissive`, módulo o `su` presentes) o error.
- **Selector de ADB**: `Auto` (primero `PATH`, luego el bundle), `Sistema`,
  `Del bundle` (`assets/adb-macos`, universal x86_64/arm64, Apache-2.0) y
  `Manual` + **Browse adb**. Se muestra solo el origen (`auto (adb)`,
  `manual (adb)`, etc.), sin rutas locales en la UI.
- **Acciones**: **▶ EJECUTAR ROOT** (botón grande, confirmación con
  dispositivo/serial/fingerprint/parche/SELinux y aviso si no está limpio),
  **Doctor**, **Cleanup** (confirmación; no desinstala BootRoot/Shizuku) y
  **Uninstall everything** (texto rojo, doble confirmación, aviso de que
  desinstala BootRoot y Shizuku-Next y reinicia). Todos se deshabilitan
  mientras corre una operación.
- **ProgressBar**: 7 segmentos, texto `Paso N/7: descripción` y porcentaje;
  parsea `[*] Step N:` y las líneas `OK:`/`FAIL:`/`WARN:`/`SKIP:` de la
  salida verbose de `root.py`. Las líneas `FAIL: Step N` no duplican evento.
- **LogView**: `tk.Text` monoespaciado con colores (OK verde, FAIL rojo,
  `[+]` azul, `[*]` gris, comandos `$` atenuados), auto-scroll, **Copy Log**
  y **Save Log** con timestamp; redacta el serial en las líneas mostradas
  (`<serial>`) salvo `--show-serial`.
- **Footer/About**: versión 1.0, enlace al repositorio y diálogo About con
  banner, limitaciones (Permissive, dependencia de parche/CVE, KDP/DEFEX,
  daemon sin allowlist, `su` sin estado, Cleanup/payloads), disclaimer y
  créditos.
- **Iconos y assets**: `icon.png/.icns/.ico` y banner generados con Pillow;
  `assets/screenshots/` contiene capturas reales de idle, running, success,
  error y about.

### 10.2 RootRunner, eventos y cierre limpio

`root_runner.py` implementa `RootRunner` (y `UninstallRunner` para la
retirada completa). En desarrollo ejecuta `python root.py <modo> --serial …
--adb-path … --verbose`; en el bundle PyInstaller el ejecutable es la
propia app, así que `RootRunner` invoca `sys.executable --root-cli …` y
`main.py` despacha ese modo con `runpy.run_path()` sobre el `root.py`
incluido como dato (`Contents/Resources/pc-root-tool/root.py`). Esto evita
duplicar un segundo intérprete en el bundle y funcionó en macOS con
`--windowed` (stdout/stderr redirigidos por tubería al subproceso).

El hilo lector de `RootRunner` emite a una `queue.Queue` eventos
`log_line`, `step_start`, `step_ok`, `step_fail` y `done`; la UI los consume
en el hilo de Tk con `after(50, …)`. Al cerrar la ventana, recibir
`SIGTERM`/`SIGINT` o pulsar cerrar durante una operación, `stop()` envía
`SIGTERM` al grupo de procesos (`start_new_session` en POSIX) y programa
`SIGKILL` tras 2 s si el hijo sigue vivo; no quedan `root.py`/`adb`
huérfanos. `UninstallRunner` empuja el `uninstall_all.sh` incluido en
`assets/` a `/data/local/tmp`, lo ejecuta con `--no-reboot` y después envía
`adb reboot`.

### 10.3 Errores y entorno de build

- Si falta `root.py`, aparece una barra roja con **Browse root.py**; si
  falta `adb`, el estado pasa a error con **Del bundle** o **Browse adb**;
  sin dispositivo se muestra “Conecta el teléfono con depuración USB
  activada”; si el preflight de `root.py` falla, el log muestra su error y
  se sugiere **Doctor**.
- **Tk en macOS 26**: el Python 3.9 del sistema (Tk 8.5) no dibuja los
  Labels/Canvas de CustomTkinter (la ventana aparece vacía). La GUI y el
  bundle se construyeron con Python 3.12.16 standalone + Tk 9.0,
  CustomTkinter 6.0.0, Pillow 13.0.0 y PyInstaller 6.22.3.
- `build.py` construye `--onedir --windowed`, incluye `root.py`,
  `payloads/`, `assets/` (con `adb-macos`, iconos, banner, capturas y
  `uninstall_all.sh`), `--collect-data customtkinter`, icono `.icns`,
  bundle id `com.cast131.uhidroot`, fija versión 1.0 en `Info.plist` y
  re-firma ad-hoc. El bundle resultante mide **52 MB** en macOS x86_64, se
  abre con doble clic (`open dist/uhidroot.app` verificado; proceso y
  ventana `uhidroot`) y no se commitea a Git.

### 10.4 Pruebas en macOS

En un SM-G990U3 real con BootRoot deshabilitado temporalmente
(`pm disable-user --user 0 dev.local.bootroot`), arranque limpio
(`Enforcing`, sin módulo ni `su`) y un harness de Tk que pulsa los mismos
handlers de la UI y captura la ventana con CoreGraphics desde el propio
proceso:

1. **Idle**: estado verde “Limpio — listo para root”, serial `REDACTED`,
   fingerprint/parche correctos, SELinux Enforcing.
2. **Doctor**: log con secciones de diagnóstico y serial redactado, sin fuga.
3. **Run**: confirmación → pasos 1–7, barra 5/7 al 57 % capturada en
   running, `joeykrim=PASS, iboalali=PASS`, `ROOT OK`, 100 %, estado
   amarillo “Root activo (Permisivo)” y SELinux Permissive (~60 s en la
   prueba GUI).
4. **Cleanup**: log completo; verificado en dispositivo que
   `/system/bin/su`, copia sombra, payload `su` y socket desaparecen.
5. **About**: contenido con limitaciones y disclaimer.
6. **Cierre durante operación**: con un `root.py` lento simulado, cerrar la
   app mata el PID hijo y su grupo (`alive=False, pg_alive=False`).
7. **Error**: con un `adb` falso sin dispositivos, StatusCard roja “Sin
   dispositivo”.
8. **Bundle**: `--root-cli --dry-run` rc=0, `--root-cli doctor` rc=0,
   doble clic y cierre limpio; `Info.plist` 1.0 y firma ad-hoc.

Tras Cleanup se observó que los payloads de `/data/local/tmp` quedan
borrados y que, sin ellos, BootRoot no puede ejecutar el auto-root en el
siguiente reinicio. Se restauraron los 7 payloads desde
`pc-root-tool/payloads/`, se reinició y se verificó el auto-root completo
(`Permissive`, `mod_kdp_root` Live, daemon `su`, `/system/bin/su -c id` →
`uid=0`, `AUTO_ROOT_DONE`, `su_ready=1`).

### 10.5 Limitaciones de la GUI

- Requiere Python 3.12+/Tk 8.6+ en macOS para desarrollo (el Tk 8.5 del
  sistema no sirve); el bundle actual es macOS x86_64 con Tk 9.0 y
  `adb-macos`; Apple Silicon, Windows y Linux no se probaron
  (habría que reconstruir con el Python/plataforma correspondiente).
- Firma ad-hoc: para distribución sin Gatekeeper hace falta Developer ID +
  notarización; si macOS transloca el `.app` en solo lectura, `root.py`
  puede fallar al escribir `pc-root-tool/logs` dentro del bundle.
- Hereda todas las limitaciones de la cadena (Permissive, dependencia de
  CVE/parche/KDP/DEFEX, `u:r:kernel:s0`, daemon `su` sin allowlist, `su`
  sin estado, Root Checker por UI best-effort).
- **Cleanup borra los payloads**: tras Cleanup + reboot el auto-root de
  BootRoot no se ejecutará hasta volver a ejecutar `root.py`/la GUI (que
  los empuja de nuevo). Cleanup no desinstala BootRoot/Shizuku.
- **Uninstall everything** tiene doble confirmación y se revisó el flujo,
  pero no se ejecutó destructivamente en esta sesión.
- El bundle `.app` no se commitea; se distribuye aparte (GitHub Releases).

## 11. Estado final, limitaciones y divulgación responsable

### 11.1 Qué funciona

En el SM-G990U3 probado:

- Los leaks de KASLR y del heap de `uhid_device` funcionan desde el
  dominio `shell`.
- La escritura UAF de 8 bytes funciona y puede limpiar el global
  `selinux_enforcing` de Samsung, poniendo SELinux en Permissive sin
  panic.
- El parche capability-only de `bprm->cred` da al hijo shell
  `CAP_SYS_MODULE` manteniendo uid 2000 y sobreviviendo a KDP/EL2.
- Un módulo externo mínimo que usa `prepare_ro_creds` + `kdp_assign_pgd`
  más el sync DEFEX produce un proceso `uid=0` con capabilities completas.
- Hay un `su` funcional en memoria: `/system/bin/su` (bind mount con labels
  preservados) habla con el daemon en `/data/local/tmp/su.sock`; **Root
  Checker Basic (joeykrim) y Basic Root Checker (iboalali) confirman root**.
- `src/pc-root-tool/root.py` automatiza la cadena completa por ADB desde un
  dispositivo limpio, con verificación por paso, `doctor`, `--dry-run`,
  `cleanup` y Root Checker PASS (probado en SM-G990U3, `ROOT OK`).
- La GUI de escritorio (`src/pc-root-tool/gui/`, CustomTkinter +
  PyInstaller) ejecuta `root.py` como subproceso con estado, barra de 7
  pasos, log en vivo, confirmaciones y cierre limpio; bundle macOS de 52 MB
  arrancado con doble clic y flujo completo probado en dispositivo real.
- `BootRoot` + Shizuku-Next re-aplican la cadena automáticamente en el
  arranque (~60–90 s con la copia sombra de `/system/bin`).
- El bootloader sigue bloqueado, el dispositivo sigue usable entre
  reinicios y el Knox warranty bit observado permanece en `0x0`;
  `/system` y las particiones no se tocan.
- La app manager tiene toggle on/off, Run now manual, visor de log y un
  script de desinstalación limpio.

### 11.2 Qué no funciona o queda limitado

Esta es la parte honesta, y importa más que la salida de éxito:

- **SELinux debe estar en Permissive.** `selinux_capable` deniega
  `CAP_SYS_MODULE` al dominio `shell`, así que `finit_module` falla con
  `EPERM` mientras está Enforcing. La cadena cambia primero el switch
  global de enforcement y lo deja en Permissive. No hay forma funcional en
  esta cadena de revertirlo desde dentro del contexto root.
- **La credencial root está en `u:r:kernel:s0`.** Con Enforcing activo,
  una shell root hereda descriptores abiertos por `u:r:shell:s0`; SELinux
  deniega `FD__USE` sobre esos descriptores. Abrir descriptores nuevos o
  una PTY nueva después del cambio de credencial permite E/S básica y
  builtins, pero ejecutar binarios de `/system/bin` falla (rc 127), crear
  archivos en `/data/local/tmp` da `EACCES` y escribir en
  `/sys/fs/selinux/enforce` da `EACCES`. Una shell funcional en Enforcing
  necesitaría un dominio SELinux propio como `u:r:ksu:s0` o un cambio de
  política, ninguno implementado aquí.
- **Sin root persistente ni gestor `su` completo.** Hay un daemon `su`
  mínimo en memoria (Sesión 15) y `/system/bin/su` por bind mount, pero no
  hay Magisk/KernelSU, allowlist de permisos, `su` con estado persistente
  ni instalación en `/data/adb`. El módulo, el daemon y los mounts
  desaparecen al reiniciar y se recrean en cada boot.
- **Daemon `su` sin allowlist.** Acepta cualquier cliente local que pueda
  conectar a `/data/local/tmp/su.sock` (0666); solo registra uid/pid/comando
  en `su.log`. Con SELinux Permissive, cualquier app local con acceso puede
  ejecutar comandos root. Añadir allowlist por paquete/UID es trabajo futuro.
- **`su` interactivo sin estado persistente.** Cada línea se ejecuta en un
  `/system/bin/sh -c` nuevo; `cd` y variables no persisten entre líneas.
  Basta para Root Checker, no es una shell interactiva completa.
- **Copia sombra y rutas de `su` ausentes.** Exponer `/system/bin/su` sin
  tocar `/system` implica copiar `/system/bin` (~64 MB) a
  `/data/local/tmp/.su_bin_shadow`, preservar labels y hacer bind mount;
  añade ~26–33 s al auto-root. `/system/xbin/su`, `/sbin/su`, `/su/bin/su`
  y `/magisk/.core/bin/su` no existen en este layout Android 16 y no se
  crean; `/system/bin/su` es suficiente para los checkers probados.
- **Especificidad de dispositivo y build.** Los offsets, vermagic del
  módulo, CRCs, IDs de tipo CFI, direcciones KDP y ubicación de
  `selinux_enforcing` están atados a `SM-G990U3` / `G990U3UESOIZK2` /
  Linux 5.4.289-qgki. Otros builds requieren re-derivar desde su propio
  `kernel.elf` y firmware.
- **Dependencia de CVE.** CVE-2026-98499 y CVE-2026-99491 son públicos; el
  build objetivo carece de sus fixes. Una futura actualización de Samsung
  que incluya los fixes de Wacom romperá la cadena. El módulo también
  requiere el loader de módulos del kernel y la presencia de
  `prepare_ro_creds` / `kdp_assign_pgd`; un dispositivo sin KDP o con la
  carga de módulos deshabilitada necesitaría otro camino.
- **Fiabilidad.** El reclaim 99491 es probabilístico. La implementación
  verifica cada escritura por residuo y reintenta, pero un reclaim fallido
  todavía puede provocar panic sobre un objeto malo. La carga del arranque
  temprano es el peor momento para esto, por eso el script de boot espera
  a que baje la load average y reintenta. El trigger de boot asume una
  ventana de arranque de unos 60–90 segundos, incluyendo ~26–33 s de la
  copia sombra de `/system/bin` necesaria para `su`.
- **Prueba del desinstalador.** `scripts/uninstall_all.sh` es idempotente,
  incluye ahora la limpieza de Sesión 15 (kill del daemon `su`, `umount` de
  bind mounts, borrado de copia sombra y `su`) y su sintaxis se comprobó con
  `sh -n`; la desinstalación destructiva completa no se ejecutó. Se provee
  como script documentado para un dispositivo que el propietario acepte
  resetear. Si se ejecuta como `shell` sin root, los pasos que requieren
  root pueden fallar y el reinicio final limpia daemon/mounts/módulos.
- **GUI de escritorio.** Requiere Python 3.12+/Tk 8.6+ en macOS para
  desarrollo (el Tk 8.5 del Python del sistema en macOS 26 no renderiza
  CustomTkinter). El bundle macOS probado es x86_64, con firma ad-hoc (sin
  notarizar); Apple Silicon, Windows y Linux no se probaron. `Cleanup`
  borra los payloads de `/data/local/tmp`, así que el auto-root de BootRoot
  no se ejecutará en el siguiente boot hasta volver a ejecutar
  `root.py`/la GUI; `Uninstall everything` tiene doble confirmación pero no
  se probó destructivamente. El `.app` no se commitea.
- **Entorno de build del módulo.** Se compiló en macOS con shims de host;
  un host Linux con el mismo source y toolchain es más simple. Los shims
  no se incluyen porque son específicos del host y el árbol de Samsung no
  se redistribuye.

### 11.3 Divulgación responsable

Ambas vulnerabilidades de kernel son públicas:

| CVE | Publicado (NVD) | Estado NVD al escribir esto | Commits de fix |
|---|---|---|---|
| CVE-2026-98499 | 2026-10-18 | Received; CVSS 3.1 8.1 HIGH | upstream `9aa237cf66495b2426ddde8532e9b08a0ed83aaa`; refs stable de NVD incluyen `eaa7d29341ef4b91e84ad097562982288a7c376c` |
| CVE-2026-99491 | 2026-11-19 | Received | upstream `ef32877368a7013c060ef6bd03a30b6da2fe0c41`; backport 6.12 `1178927ffa54a1f9e52fa4e5974862023237fce6` |

El nivel de parche reportado del dispositivo es 2026-11-05 y el build no
contiene los fixes; ambos exploits se verificaron contra él. El paso
específico de Samsung — cargar un módulo mínimo con la credencial
capability-only para llamar a la API KDP propia de Samsung — no es un 0-day
separado de corrupción de memoria sin parchear; es un abuso de una interfaz
de vendor expuesta que se vuelve alcanzable por la primitiva pública de
escritura. Este repositorio no incluye ningún 0-day de kernel no
divulgado. Consulta `responsible_disclosure.md` para el registro completo
de divulgación y enlaces.

## 12. Trabajo relacionado

- **CVE-2026-98499 / CVE-2026-99491, investigación upstream** de
  `woshigenm`: PoCs para 6.12/5.15 y el análisis del OOB read de Wacom y
  la UAF del `input_dev` hermano; los ports 5.4 derivan de esos trabajos.
- **KernelSU** y **Root-My-Galaxy-Payloads**: el patch Samsung
  KDP/RKP/DEFEX muestra el patrón `prepare_ro_creds` + `kdp_assign_pgd` +
  `ksu_samsung_defex_sync_current` usado por este módulo.
- **S24U-99491-RootTimer** (`mense/S24U-99491-RootTimer`): port de la
  clase 99491 a un kernel Samsung más nuevo; mostró que el cambio de
  identidad dispara el panic `uid_checking` de KDP y que capability-only
  lo evita.
- **ghostlock-a17** (`mobilehackinglab/ghostlock-a17`): cadena Samsung
  6.12 con forging de usermode-helper; requiere lectura/escritura
  arbitraria completa, por eso se descartó aquí.
- **Shizuku / Shizuku-Next** (`RikkaApps/Shizuku`,
  `rushiranpise/Shizuku-Next`): IPC de ADB-shell para ejecutar comandos
  en el dominio `shell` y arranque por wireless debugging.
- **UniRoot-Next** (`MahanYTT/UniRoot-Next`) y payloads KernelSU:
  managers de rooting más amplios para Samsung/GKI; este trabajo está
  acotado a un dispositivo 5.4.
- **DirtyFrag** (`v4bel/dirtyfrag`) y otra investigación LPE reciente se
  consultaron como contexto de diseño de primitivas/allocator.

## 13. Reproducibilidad y verificación

El repositorio público contiene solo fuentes sanitizadas, notas de
análisis, logs crudos seleccionados y capturas de UI. No contiene
firmware, `boot.img`, `kernel.elf`, source de Samsung, APKs, keystores ni
contraseñas de firma. Las únicas excepciones binarias son los payloads
precompilados y sanitizados de `src/pc-root-tool/payloads/` (ELF y `.ko`
sin `debug_info`) y el `adb-macos` universal de la GUI (Platform-Tools,
Apache-2.0); el bundle `.app` no se commitea.

Una reproducción de alto nivel en un SM-G990U3 propio con el mismo build:

1. Extrae `kernel.elf`/`kallsyms` de tu propio firmware (por ejemplo con
   `unpack_bootimg` y `vmlinux-to-elf`) y deriva los símbolos de enlace.
2. Compila `poc_leak_5.4` y verifica el leak y el slide desde `shell`.
3. Compila `poc_write_5.4` y verifica que `getenforce` pasa a Permissive
   con el global `selinux_enforcing`.
4. Obtén el source Samsung 5.4.289 + delta OIZK2 y compila
   `mod_kdp_root.ko` con vermagic, CRCs, CFI y stack-protector de la
   Sección 6.
5. Compila `poc_capmod`; ejecútalo con las direcciones de runtime de
   `prepare_ro_creds`, `kdp_assign_pgd`, `put_cred`, `get_task_creds` y
   `set_task_creds`; verifica `uid=0` y capabilities.
6. Instala Shizuku-Next, autorízalo en wireless debugging y activa
   start-on-boot y watchdog.
7. Compila e instala `src/bootroot`; ábrelo una vez y autorízalo en
   Shizuku.
8. Coloca `auto_root_cmd.sh`, `mod_kdp_root.ko` y los PoCs en
   `/data/local/tmp`; prueba con **Run now** desde Enforcing limpio.
9. Reinicia con el toggle activado y comprueba `getenforce` Permissive,
   `mod_kdp_root` en `/proc/modules`, `uid=0(root)` y `AUTO_ROOT_DONE` en
   `/sdcard/auto_root_log.txt`, y estado completado en la UI.
10. Para deshacer, revisa y ejecuta `scripts/uninstall_all.sh` (rollback
    completo documentado en el README).

Chequeos importantes para cualquier reproducción: el módulo debe cargarse
solo después de que SELinux esté Permissive; nunca uses el parche de
identidad de `bprm->cred` (puede provocar panic en el chequeo EL2 de KDP);
y espera una pérdida temporal de wireless debugging/inicio de Shizuku si el
sistema rechaza escrituras directas de settings desde shell. El camino
Toggle OFF + reinicio de la app está verificado para omitir la cadena
(Enforcing, sin módulo, sin log), así que el experimento se puede dejar en
un estado no-root entre pruebas.

## 14. Trabajo futuro

- **Dominio SELinux**: hace falta un dominio propio `u:r:ksu:s0` o
  política/dominio equivalente para una shell root que siga funcionando en
  Enforcing y pueda ejecutar binarios del sistema. Un módulo KDP mínimo es
  una primitiva de credenciales, no una solución completa de dominio de
  seguridad.
- **Allowlist en el daemon `su`**: validar paquete/UID del cliente
  (`SO_PEERCRED` + `/data/system/packages.list`) y ofrecer una UI mínima de
  concesión de permisos, en lugar de aceptar cualquier cliente local.
- **`su` interactivo con estado persistente**: mantener una sesión de shell
  por conexión (cwd, variables, entorno) en vez de un `/system/bin/sh -c`
  por línea; y añadir un watchdog que relance el daemon si muere.
- **Optimizar la copia sombra**: evitar copiar ~64 MB de `/system/bin` en
  cada boot (por ejemplo, bind mounts por entrada desde un helper nativo o
  un overlay válido) para reducir los ~26–33 s añadidos al arranque.
- **Gestor persistente / KernelSU 5.4**: portar un manager o daemon
  compatible con KernelSU a KDP 5.4 una vez que exista un dominio SELinux
  funcional; mantener el módulo pequeño y evitar live text patching.
- **Build portable del módulo**: automatizar el pipeline de
  source/CRC/CFI de Samsung para otros builds 5.4 y explorar un loader
  symbol-aware; la reconstrucción de `Module.symvers` 5.4 desde
  `kernel.elf` es una técnica reutilizable.
- **Fiabilidad**: reducir la ventana de boot y la varianza del reclaim con
  mejor grooming del allocator y detección determinista de evdev;
  pre-abrir fds y minimizar reintentos de `auto_root_cmd.sh`.
- **Validación del desinstalador**: ejecutar la desinstalación destructiva
  completa en un dispositivo desechable y verificar la checklist de
  `analysis/sesion12_pulido_auto_root.md`.
- **Portabilidad del script PC**: parametrizar payloads/offsets para otros
  builds y añadir pruebas automáticas de `root.py` (por ejemplo, simular
  `--force` y estados de error sin dispositivo físico); mantener el
  conjunto actual específico de G990U3UESOIZK2.
- **GUI multiplataforma y distribución**: construir y probar el bundle en
  macOS arm64/universal2, Windows y Linux; firmar con Developer ID,
  notarizar y publicar un `.zip` en GitHub Releases; considerar un
  `--log-dir` escribible para evitar problemas si macOS transloca el `.app`
  en solo lectura.
- **Divulgación**: notificar a seguridad de Samsung el abuso de KDP/KFD
  si se desea hardening de vendor; los bugs de memoria ya son públicos y
  están corregidos upstream.

## 15. Referencias

1. NVD — CVE-2026-98499: <https://nvd.nist.gov/vuln/detail/CVE-2026-98499>
2. NVD — CVE-2026-99491: <https://nvd.nist.gov/vuln/detail/CVE-2026-99491>
3. PoC y análisis upstream de CVE-2026-98499:
   <https://github.com/woshigenm/CVE-2026-98499>
4. PoC, EXP y análisis upstream de CVE-2026-99491:
   <https://github.com/woshigenm/CVE-2026-99491>
5. Fix de Linux stable para CVE-2026-98499:
   <https://git.kernel.org/stable/c/9aa237cf66495b2426ddde8532e9b08a0ed83aaa>
6. Fix de Linux stable para CVE-2026-99491:
   <https://git.kernel.org/stable/c/ef32877368a7013c060ef6bd03a30b6da2fe0c41>
7. KernelSU: <https://github.com/tiann/KernelSU>
8. Root-My-Galaxy-Payloads:
   <https://github.com/BuSung-dev/Root-My-Galaxy-Payloads>
9. S24U-99491-RootTimer: <https://github.com/mense/S24U-99491-RootTimer>
10. ghostlock-a17:
    <https://github.com/mobilehackinglab/ghostlock-a17>
11. Shizuku: <https://github.com/RikkaApps/Shizuku>
12. Shizuku-Next: <https://github.com/rushiranpise/Shizuku-Next>
13. Shizuku-API: <https://github.com/RikkaApps/Shizuku-API>
14. UniRoot-Next: <https://github.com/MahanYTT/UniRoot-Next>
15. dirtyfrag: <https://github.com/v4bel/dirtyfrag>
