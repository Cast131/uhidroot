# mod_kdp_root

Módulo externo mínimo para el flujo de credenciales KDP (EL2) de Samsung
en Linux 5.4.289-qgki. No es un build de KernelSU.

Flujo tras `finit_module` desde el hijo capability-only:
1. `init_module` captura `current` y encola `kdp_worker` en `system_wq`.
2. El kworker (root/`init_cred`) llama a `prepare_creds()` y luego a
   `prepare_ro_creds(rw, 0, target)` resuelto en runtime.
3. Instala la cred RO en `target->real_cred` / `target->cred` (offsets
   0x800 / 0x808), llama a `kdp_assign_pgd(target)`, ajusta
   `user->processes` y libera las creds antiguas.
4. De vuelta en `init_module`, llama a `get_task_creds` / `set_task_creds`
   con el centinela de sincronización DEFEX `(1,1,1,flags)` para que DEFEX
   PED acepte la tarea.

Parámetros: `prepare_ro_creds_addr`, `kdp_assign_pgd_addr`, `put_cred_addr`,
`get_task_creds_addr`, `set_task_creds_addr`, `real_cred_off`, `cred_off`.
Todas las direcciones son de runtime (el loader suma el slide KASLR).

Compilar requiere el árbol fuente Samsung 5.4.289 correspondiente y la
configuración exacta de vermagic/CFI/MODVERSIONS descrita en
`../../docs/writeup.md`. No se redistribuye `.ko` ni código fuente de
Samsung; el módulo es GPL-2.0 y declara `MODULE_LICENSE("GPL")`.
