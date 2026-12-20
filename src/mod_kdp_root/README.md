# mod_kdp_root

Minimal external module for Samsung's KDP (EL2) credential flow on Linux
5.4.289-qgki. It is not a KernelSU build.

Flow after `finit_module` from the cap-only child:
1. `init_module` captures `current` and queues `kdp_worker` on `system_wq`.
2. The kworker (root/`init_cred`) calls `prepare_creds()` and then the
   runtime-resolved `prepare_ro_creds(rw, 0, target)`.
3. It installs the RO cred on `target->real_cred` / `target->cred`
   (offsets 0x800 / 0x808), calls `kdp_assign_pgd(target)`, adjusts
   `user->processes`, and releases the old creds.
4. Back in `init_module`, it calls `get_task_creds` / `set_task_creds`
   with the DEFEX sync sentinel `(1,1,1,flags)` so DEFEX PED accepts the task.

Parameters: `prepare_ro_creds_addr`, `kdp_assign_pgd_addr`, `put_cred_addr`,
`get_task_creds_addr`, `set_task_creds_addr`, `real_cred_off`, `cred_off`.
All addresses are runtime (KASLR slide added by the loader).

Building requires the matching Samsung 5.4.289 source tree and the exact
vermagic/CFI/MODVERSIONS setup described in `../../docs/writeup.md`. No `.ko`
or Samsung source is redistributed here; the module is GPL-2.0 and declares
`MODULE_LICENSE("GPL")`.
