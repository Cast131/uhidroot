# Estado de divulgación responsable

Última comprobación: 2026-12-19 (consultas a la API de NVD contra
`services.nvd.nist.gov/rest/json/cves/2.0`).

## CVE utilizados por esta cadena

| CVE | Componente | Publicado en NVD | Estado NVD en la consulta | CVSS | Fix público |
|---|---|---|---|---|---|
| CVE-2026-98499 | HID/Wacom: OOB read en `wacom_wac_pen_serial_enforce()` | 2026-10-18 | Received | 3.1: 8.1 HIGH | Upstream `9aa237cf66495b2426ddde8532e9b08a0ed83aaa`; refs stable incluyen `eaa7d29341ef4b91e84ad097562982288a7c376c` |
| CVE-2026-99491 | HID/Wacom: UAF en `wacom_intuos_pad` (`touch_input` hermano colgado) | 2026-11-19 | Received | No proporcionado en el JSON de NVD en la consulta | Upstream `ef32877368a7013c060ef6bd03a30b6da2fe0c41`; backport 6.12 `1178927ffa54a1f9e52fa4e5974862023237fce6` |

Páginas de NVD:

- <https://nvd.nist.gov/vuln/detail/CVE-2026-98499>
- <https://nvd.nist.gov/vuln/detail/CVE-2026-99491>

Repositorios públicos de investigación upstream del autor de los CVE:

- <https://github.com/woshigenm/CVE-2026-98499>
- <https://github.com/woshigenm/CVE-2026-99491>

La lista de referencias de NVD para ambos CVE contiene los commits de fix
correspondientes en `git.kernel.org/stable/c/...`. La tabla anterior
registra el commit upstream nombrado por el README upstream y el commit
stable usado por el backport 6.12; consulta NVD para el conjunto completo
de backports stable.

## Estado del dispositivo objetivo

- Dispositivo: SM-G990U3 (`r9q`), Android 16 / One UI 8.
- Kernel/build: `5.4.289-qgki-32192773-abG990U3UESOIZK2`
  (`G990U3UESOIZK2`), nivel de parche reportado 2026-11-05.
- El build era empíricamente vulnerable a **ambos** CVE durante esta
  investigación (las primitivas de leak y write funcionaron), por lo que
  los fixes no están integrados en este build de vendor pese a la
  existencia de commits públicos de corrección.
- No existe el paquete `com.sdet.fotaagent` en este dispositivo; el
  auto-trigger usa la ruta de arranque con wireless debugging de
  Shizuku-Next en lugar de la ruta de system UID de Samsung.

## ¿Hay algún 0-day no divulgado aquí?

**No se incluye ningún 0-day no divulgado de corrupción de memoria del
kernel en este repositorio.** La cadena se apoya en dos CVE públicos con
fixes upstream públicos y entradas en NVD:

1. CVE-2026-98499 se usa solo para disclosure de KASLR/heap.
2. CVE-2026-99491 se usa para la escritura restringida de 8 bytes al
   global `selinux_enforcing` de Samsung y para el parche capability-only
   de credenciales.

El paso restante es un abuso específico de Samsung de la API legítima de
credenciales KDP (EL2): tras obtener `CAP_SYS_MODULE` con la primitiva
pública de escritura y poner SELinux en Permissive, un módulo mínimo sin
firma llama a `prepare_ro_creds` + `kdp_assign_pgd` y sincroniza DEFEX.
Eso es una técnica de explotación/diseño de vendor, no una vulnerabilidad
de memoria separada ni un 0-day no divulgado. No se le ha asignado un CVE.
Si se desea más endurecimiento del vendor, este comportamiento de carga de
módulo con KDP puede reportarse al equipo de seguridad de Samsung; no
bloquea la publicación de la cadena de CVE ya públicos.

## Registro de publicación

- Los snapshots de investigación upstream usados aquí tienen fecha
  2026-11-26 (commit de cabeceras de licencia/SPDX).
- Este trabajo se realizó el 2026-12-19 en el laboratorio y se publica
  después de que ambos registros de NVD ya eran públicos (2026-10-18 y
  2026-11-19).
- Este repositorio no divulga ninguna vulnerabilidad en embargo, reporte
  privado de crash ni cadena de exploit no publicada.
- Antes de publicar, vuelve a comprobar los estados de NVD y las
  referencias de fix; "Received" es el estado de NVD en la consulta del
  2026-12-19 y puede cambiar a "Analyzed" o a un CVSS actualizado más
  adelante.
