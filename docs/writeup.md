# Re-establishing root on a locked Samsung SM-G990U3

## Two public Wacom CVEs, a Samsung KDP credential pivot, and a boot-time auto-root

## Abstract

This paper documents an end-to-end root chain for the Samsung Galaxy S21 FE
5G (SM-G990U3, `r9q`), running Android 16 / One UI 8 on kernel
5.4.289-qgki, build `G990U3UESOIZK2`, with a locked bootloader and a
reported security patch level of 2026-11-05. The chain combines two publicly
disclosed Wacom HID vulnerabilities — CVE-2026-98499 (OOB read) and
CVE-2026-99491 (use-after-free write) — with a Samsung-specific credential
pivot. The first two stages are ported to Linux 5.4; the final privilege
transition uses a small, unsigned external module that invokes Samsung's
legitimate KDP (EL2) credential API rather than attempting to forge
protected credentials. A custom Android app (`BootRoot`) re-runs the chain
on every boot through Shizuku-Next, producing an ephemeral `uid=0` process
with full capabilities about a minute after boot. The device remains
`Knox 0x0`, the bootloader stays locked, and no partition or `/system` file
is modified. SELinux must be `Permissive` for the module load and the
resulting credential has the `u:r:kernel:s0` domain, so this is not a
classic persistent `su` root; the paper is explicit about those limits.

## 1. Introduction

Samsung's 2026 firmware cycle closed many of the paths that had previously
made Galaxy devices approachable to community rooting. The bootloader is
locked, there is no officially supported way to unlock it on US carrier
models, KASLR is active, kernel text is protected by CFI and RKP-style
integrity checks, SELinux runs in `Enforcing`, and Samsung's `DEFEX` and
`KDP` (Knox Data Protection) components monitor credential transitions from
EL2. The community has produced valuable work for newer kernels: KernelSU
and its Samsung KDP-aware patches, `Root-My-Galaxy-Payloads`, the
`S24U-99491-RootTimer` port of CVE-2026-99491 to a 5.15/6.x Samsung
platform, and `ghostlock-a17` for 6.12. None of those directly fit a 5.4
Galaxy S21 FE build.

The starting point of this work was a pair of public HID vulnerabilities
affecting the Wacom driver reachable through `/dev/uhid`: an information
leak (CVE-2026-98499) and a controlled write primitive (CVE-2026-99491).
Both were publicly documented by their author (`woshigenm`) and appear in
NVD. The question was whether they could be adapted to this older vendor
kernel and, more importantly, whether the resulting write primitive could
cross Samsung's KDP boundary to obtain real `uid=0`.

The contributions of this write-up are:

1. A 5.4 adaptation of the CVE-2026-98499 leak, including the 5.4
   `uhid_device` layout and the CFI-thunk slide calculation.
2. A 5.4 adaptation of the CVE-2026-99491 write primitive, including the
   5.4 `input_dev` offsets and Samsung's real SELinux enforcement global.
3. A capability-only credential pivot. Directly changing uid/euid in a
   `bprm->cred` is rejected by Samsung KDP's EL2 identity check and can
   panic the device. Keeping the uid at 2000 while setting only capability
   bits survives the KDP transition, giving the process `CAP_SYS_MODULE`
   and friends.
4. A minimal external 5.4 KDP module (`mod_kdp_root`) built on macOS with
   NDK clang 21 against a Samsung 5.4.289 source tree, with exact vermagic,
   MODVERSIONS CRCs reconstructed from `kernel.elf`, and CFI type-id
   compatibility verified against the device kernel.
5. A complete boot-time automation path using Shizuku-Next's wireless
   debugging startup and a small Android app (`BootRoot`) that receives
   `BOOT_COMPLETED`, starts a foreground service, and runs the chain as the
   `shell` user. The result is an automatic, in-memory root refresh every
   boot.

The result is intentionally narrow: it works on this specific build, it
leaves SELinux Permissive after the run, and it does not provide a
persistent `su` daemon or a permissive-free `u:r:ksu:s0` domain. Those
limitations are documented in Section 8 rather than hidden.

## 2. Device, threat model, and mitigations

### 2.1 The device

| Item | Value |
|---|---|
| Model | Samsung SM-G990U3 (Galaxy S21 FE 5G, `r9q`) |
| OS | Android 16 / One UI 8 |
| Kernel | Linux 5.4.289-qgki-32192773-abG990U3UESOIZK2 |
| Build | `G990U3UESOIZK2` |
| Security patch level | 2026-11-05 |
| Bootloader | Locked, no unlock path used |
| Knox warranty bit | 0x0 (unchanged by the chain) |
| SELinux before run | Enforcing |
| SELinux after run | Permissive (required for module load) |
| System/partition writes | None |

The device exposes `/dev/uhid` to the `shell` user (uid 2000), which is in
the `uhid` group (3011). It also has access to the tracefs `readtracefs`
group (3012); the `kmem/rss_stat/trigger` file is world-writable and is used
for credential discovery and reliability checks. `kptr_restrict` blocks
`/proc/kallsyms` from shell, so link-time addresses must come from the
device's `kernel.elf` recovered from the firmware. `CONFIG_MODULES=y`,
`CONFIG_MODULE_UNLOAD=y`, `CONFIG_MODVERSIONS=y`, and
`CONFIG_MODULE_SIG` is **not** set. User namespaces are disabled
(`CONFIG_USER_NS` is not set) and `/dev/fuse` is not available to shell.

### 2.2 What "root" means in this chain

The chain does not flash a modified boot image and does not install a
persistent root filesystem. It produces a single `uid=0` process with full
5.4 capabilities (`CapEff=CapPrm=CapBnd=0x0000003fffffffff`), exits it
after verification, and relies on `BootRoot` to re-apply the chain at the
next boot. The kernel modules (`mod_kdp_root`) live only in memory and
disappear on reboot. We therefore call it **ephemeral in-memory root with
automatic re-application**, not a persistent root.

### 2.3 Mitigation map

| Mitigation | State on target | How the chain deals with it |
|---|---|---|
| KASLR | Enabled | CVE-2026-98499 leaks `uhid_device_add_worker`'s CFI thunk and computes the slide at runtime |
| CFI_CLANG / LTO | Enabled, classic `.cfi_jt` | Indirect calls in the exploit are not needed for the write primitive; module call sites use matching type IDs and no-CFI wrappers for functions without thunks |
| SMEP/SMAP/PAN | Enabled | No userspace pointer is executed or dereferenced by the kernel; the fake `input_dev` lives in kernel heap (skb data) |
| RKP/KDP (EL2) | Enabled | Identity changes are rejected; the chain uses a capability-only cred and then Samsung's legitimate `prepare_ro_creds` API from a module |
| DEFEX | Enabled | After the KDP install, `get_task_creds`/`set_task_creds` synchronizes the task credential state |
| SELinux | Enforcing → Permissive | `selinux_capable` denies `CAP_SYS_MODULE` to the shell domain; the Session-5 write flips the global `selinux_enforcing` before `finit_module` |
| MODVERSIONS | Enabled, no `Module.symvers` shipped | CRCs are reconstructed from `__kcrctab` in `kernel.elf` and verified with genksyms |
| Module signature | Not required | `CONFIG_MODULE_SIG` is unset; the module is unsigned |
| `kptr_restrict` / no kallsyms | Enabled | Addresses come from `kernel.elf` plus the runtime slide, or from the module's parameters |
| User namespaces | Disabled | Not needed; the chain runs as `shell` with uhid/readtracefs access |

## 3. Phase 1 — KASLR and heap disclosure: CVE-2026-98499

### 3.1 The bug

`wacom_wac_pen_serial_enforce()` walks `report->field[i]->maxusage` and
calls `hid_field_extract()` with bit offset `report_offset + j *
report_size`. `maxusage` is the size of the usage array, not the number of
value slots actually present in the received report. A descriptor that
declares many usages against `Report Count = 1` therefore makes the loop
read far past the report buffer, inside the `uhid_device` allocation. The
upstream fix clamps the loop to `field->report_count`
(`9aa237cf66495b2426ddde8532e9b08a0ed83aaa`, stable
`eaa7d29341ef4b91e84ad097562982288a7c376c`). NVD lists CVE-2026-98499 as
CVSS 3.1 8.1 HIGH, published 2026-10-18.

The value read is stored in `wacom_wac->serial[0]` and emitted to
userspace as an `EV_MSC/MSC_SERIAL` event on the evdev node. The leak is
read-only; it is used only to defeat KASLR and learn the heap base.

### 3.2 Reaching Wacom from `/dev/uhid`

The exploit creates a virtual HID device through the `/dev/uhid` write ABI
(`UHID_CREATE2` with an arbitrary report descriptor, then `UHID_INPUT2`).
The descriptor must satisfy three runtime conditions:

- a `HID_DG_PEN` application collection (`0x0D0002`),
- a `HID_DG_STYLUS` physical collection (`0x0D0020`),
- a `HID_DG_TOOLSERIALNUMBER` usage (`0x0D005B`), which sets
  `WACOM_QUIRK_TOOLSERIAL` and maps the serial value to `MSC_SERIAL`,
- 2-byte `Usage Minimum`/`Usage Maximum` items (`0x1A`/`0x2A`); 1-byte
  variants silently truncate the usage list.

The device matches `wacom_features_HID_ANY_ID` with `BUS_USB`, vendor
`0x056a`, product `0x0001`. No physical HID hardware is needed.

### 3.3 5.4 layout and offsets

The upstream PoC targeted a 6.12 vendor kernel where `uhid_device` is 9248
bytes and `input2.data` is at offset 86 (`uhid + 88 + 4*idx`). On this 5.4
kernel the object layout is smaller:

- `sizeof(struct uhid_device)` is 9232 bytes (`kmalloc` order-2 / 16 KB).
- `input_buf` / `input2.data` is at `uhid + 0x40` / `uhid + 0x46`, so the
  leaked 32-bit word for usage index `idx` is at `uhid + 72 + 4*idx`.
- `waitq.head.next` is at `uhid + 0x1168` (4456), giving indices
  **1096** (low) and **1097** (high).
- `worker.func` is at `uhid + 0x23f8` (9208), giving indices **2284**
  (low) and **2285** (high).

These offsets were confirmed against the disassembly of `uhid_char_open`,
`uhid_dev_create2`, and `uhid_char_write` in `kernel.elf` (see
`analysis/uhid_worker_offset.txt`).

### 3.4 Descriptor and slide math

The report declares a usage range starting at `0x0100`, followed by the
ToolSerial usage at index `N`; the field has `Report Size = 32` and
`Report Count = 1`. The vulnerable loop reaches `j = N`, so the extract
offset is `8 + N*32` bits from `raw_data + 1`:

```
byte offset from raw_data+1 = (8 + N*32) / 8
address in uhid_device       = 70 (input2.data) + 1 + byte offset
                             = uhid + 72 + 4*N
```

Reading `N = 1096/1097` yields `waitq.head.next`, from which the
`uhid_device` base is `value - 0x1168`. Reading `N = 2284/2285` yields
`worker.func`. With `CONFIG_CFI_CLANG`, `INIT_WORK()` stores the CFI jump
table thunk (`uhid_device_add_worker.cfi_jt` at link time
`0xffffffc0117c3c94`), not the real function at `0xffffffc010e928cc`.
Therefore the slide is computed against the thunk:

```
slide = leaked_worker_func - 0xffffffc0117c3c94
```

Unlike the 6.12 example, the slide is 4 KB aligned rather than 2 MB
aligned, because the comparison target is the CFI thunk. On the first
successful port, the leaked value was `0xffffffc01181bc94`, giving
`slide = 0x58000`. The PoC validates that the leaked heap pointer has the
kernel shape (`value >> 48 == 0xffff`), that `uhid_device` is page-aligned,
and that the slide is 4 KB aligned (see
`analysis/logs/poc_leak_5.4_retry_20261219-150713.txt`).

A subtle 5.4–6.12 difference is the CFI thunk versus real function split:
the real `uhid_device_add_worker` at `0xffffffc010e928cc` is not what is
stored by `INIT_WORK()` on a CFI kernel, so the earlier check that treated
the slide against the real function as "not 2 MB aligned" was a red
herring. The correct invariant is the 4 KB-aligned slide against the CFI
thunk.

## 4. Phase 2 — 8-byte arbitrary write: CVE-2026-99491

### 4.1 The use-after-free

The wacom driver caches the sibling touch `input_dev` in
`wacom_wac->shared->touch_input`. Removing the sibling frees that
`input_dev` without clearing the cached pointer; the surviving pad device
can still deliver reports to the freed object through
`wacom_wac_pad_event()` → `input_report_switch()`. With `/dev/uhid`, the
shell user controls both the sibling removal and the pad reports. The
fix uses RCU around `touch_input` and calls `synchronize_rcu()` before
freeing (`ef32877368a7013c060ef6bd03a30b6da2fe0c41`; 6.12 backport
`1178927ffa54a1f9e52fa4e5974862023237fce6`). NVD published CVE-2026-99491
on 2026-11-19.

### 4.2 Reclaiming the freed `input_dev`

The freed object is in `kmalloc-2k` (`sizeof(struct input_dev) = 1576`).
The PoC opens 24 `socketpair(AF_UNIX)` pairs, enlarges their buffers, and
writes 1664-byte payloads so that skb data reclaims the freed slot. The
spray is spread across CPUs and time (defaults 4096 writes over ~300 ms)
because the actual `kfree` may be delayed until the input reader closes
the evdev node. The payload is a fake `input_dev` with a controlled
`vals` pointer and controlled bitmaps but no function pointers, so the
subsequent report path does not require an indirect call and classic CFI
never runs.

### 4.3 The two eight-byte stores

The surviving pad's MUTE report reaches `input_event()` and then
`input_handle_event()`. Depending on the crafted state, two kinds of
eight-byte stores can be produced at the arbitrary `vals` address:

- **Switch word**: `EV_SW`, `SW_MUTE_DEVICE`, value 0 — bytes
  `05 00 0e 00 00 00 00 00`. This is used for a controlled non-zero word
  (e.g. capability words).
- **SYN zero word**: with the inline `sw[]` state bit left clear, the
  switch event is dropped and `input_sync()`'s `EV_SYN/SYN_REPORT` stores
  eight clean zero bytes at `vals[0]`.

On 5.4 the `input_dev` offsets differ from the 5.15 reference:

| Field | 5.4 offset | Notes |
|---|---:|---|
| `evbit` | 40 (0x28) | same as 5.15 |
| `swbit` | 200 (0xc8) | same |
| `sw[]` | 464 (0x1d0) | same |
| `event` | 496 (0x1f0) | same |
| `grab` | 504 (0x1f8) | same |
| `event_lock` | 512 (0x200) | same |
| `num_vals` | **1512 (0x5e8)** | 8 bytes lower than 5.15 |
| `max_vals` | **1516 (0x5ec)** | |
| `vals` | **1520 (0x5f0)** | target pointer |

The `vals` pointer is the arbitrary write target. `grab` is zero, so the
SYN event is harmless.

### 4.4 Choosing the SELinux target

The original 99491 chain corrupted an `avc_node` to flip a cached
`setenforce` decision, and the original 5.15 EXP also knows
`selinux_state`. On this Samsung 5.4 build, `avc_denied()` and
`sel_write_enforce()` actually consult a separate global:

- `selinux_enforcing @ 0xffffffc013449414` (runtime
  `0xffffffc013449414 + slide`), not `selinux_state + 1`.
- `enforcing_setup` writes `0x13449418` and `0x13449414`;
  `avc_denied` loads from `x11 + 0x414` with `x11=0x13449000` and returns
  permissive when it is zero.

The first attempt against `selinux_state + 1` left `getenforce` at
Enforcing. Switching the target to the global `selinux_enforcing` made
`getenforce` flip from `Enforcing` to `Permissive` and
`/sys/fs/selinux/enforce` change from 1 to 0, with no panic or reboot
(`analysis/logs/poc_write_5.4_selinux_global_retry_20261219-151613.txt`).

The write primitive is probabilistic: reclaim misses can either retry
safely or, in the worst case, hit an unrelated object and panic. The
implementation reads back markers in the fake object (a switch-state
marker and a SYN marker) and retries until the reclaim is observed
(`sw=1 nv=1` / `syn_reclaim>0`). The boot-time script also adds 9-second
evdev probe timeouts and retries to tolerate the heavy system load during
early boot.

## 5. KDP, DEFEX, and the capability-only pivot

### 5.1 Why writing a normal credential fails

On this device `commit_creds` does not install the normal writable
`struct cred` produced by `prepare_creds()`. If `kdp_cred_enable`
(`0xffffffc0126c1df8`) is nonzero, `commit_creds`, `copy_creds`, and
`override_creds` call `prepare_ro_creds()` and store a read-only KDP
credential in `task->cred` / `task->real_cred`. That credential lives in
`cred_jar_ro`, with separate `tsec_jar` and `usecnt_jar` allocations;
the pages are protected in EL2 via `fastuh_call`. `kdp_assign_pgd`
(`0xffffffc010f53c28`) registers the task's page table with EL2. A
mismatch (`bp_task`, `bp_pgd`, `security`, `usecnt`) triggers a kernel
panic such as `KDP CRED PROTECTION VIOLATION`.

Two practical consequences were confirmed:

1. Writing euid/uid to zero inside `bprm->cred` before the commit is
   rejected by the EL2 identity check, and in the tested 5.4 build a
   double-lease attempt to do this ended in a kernel panic and reboot.
   After that panic the experiment was stopped, not retried.
2. The only identity the KDP transition accepts from a non-root caller is
   one where the identity is not escalated by the write; capabilities can
   be added without changing uid/gid/euid/egid.

### 5.2 Capability-only `bprm->cred`

`poc_capmod` (derived from `caponly.c`) stalls an `execve` at
`de_thread()` using `ptrace(PTRACE_O_TRACEEXIT)` on the thread-group
leader and a non-leader thread performing `execve`. At that point
`bprm->cred` has been through `prepare_exec_creds()` and
`cap_bprm_set_creds()` but `install_exec_creds()`/`commit_creds()` have
not run yet. The tracefs leak identifies the `bprm->cred` allocation
(`prepare_creds` call site low 21 bits `0x188d74` with slide `0x58000`,
`bytes_req=0xa8`). The UAF write then changes only the capability words:

- three overlapping fixed words at `+0x36`, `+0x3a`, `+0x3e` produce
  `CapEff = 0x0005000e0005000e` and `CapBnd = 0x000000000000000e`
  (capabilities include `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`,
  `CAP_FOWNER`, `CAP_SYS_MODULE`, `CAP_SYS_CHROOT`, `CAP_MAC_ADMIN`,
  `CAP_SYSLOG`, `CAP_WAKE_ALARM`);
- uid/gid/suid/sgid/euid/egid/fsuid/fsgid remain 2000.

Because the identity does not change, KDP accepts the committed
credential and the child survives with `uid=2000` but with
`CAP_SYS_MODULE` and the other capabilities. The test output is in
`analysis/logs/poc_caponly_write_20261219-172257.txt`. The child's
`CapEff` was `0x0005000e0005000e`, `CapBnd` `0x0e`, and there was no panic
or reboot.

This is the pivot that makes the rest of the chain possible from the
`shell` domain: `CAP_SYS_MODULE` is now available to an in-process child,
even though its uid is still 2000.

### 5.3 Loading the KDP module and synchronizing DEFEX

Loading an unsigned module from the `shell` domain is denied by SELinux's
`capable` hook even when `CAP_SYS_MODULE` is present: `finit_module`
returns `EPERM`. The chain first flips `selinux_enforcing` to zero with
`poc_write_5.4` (Section 4), then loads `mod_kdp_root.ko` from the
capability-only child. The module receives runtime addresses as module
parameters (`prepare_ro_creds`, `kdp_assign_pgd`, `put_cred`,
`get_task_creds`, `set_task_creds`, plus `real_cred_off=0x800` and
`cred_off=0x808`).

`mod_kdp_root` mirrors the KernelSU Samsung KDP design without being a
KernelSU build:

1. `init_module` runs in the target child, records `current` and the old
   credential, queues a work item on `system_wq`, and waits.
2. The worker runs in a root kworker (`current_euid() == 0`). It calls
   `prepare_creds()` to create a writable root credential, then
   `prepare_ro_creds(rw, 0, target)` to ask EL2 for the read-only KDP
   credential bound to the target.
3. It updates `target->real_cred` / `target->cred` at offsets 0x800/0x808,
   adjusts `user->processes` when the user changes, calls
   `kdp_assign_pgd(target)`, aborts the temporary credential, and drops
   the old credential twice.
4. Back in the target, it calls `get_task_creds(target, ...)` and
   `set_task_creds(target, 1, 1, 1, flags)` — the sentinel values used by
   `ksu_samsung_defex_sync_current()` — so DEFEX PED observes the new root
   identity instead of killing the process group on the next syscall.

Without the DEFEX sync, the module loaded and the child died before
printing any output (the parent saw SIGPIPE); with it, the child became
`uid=0 euid=0`, `CapEff=CapPrm=CapBnd=0x0000003fffffffff`, and exited 0
with no panic (`analysis/logs/poc_kdp_root_v2_20261219-182055.txt`).

The calls to `prepare_ro_creds`, `kdp_assign_pgd`, `put_cred`,
`get_task_creds`, and `set_task_creds` are made through
`__attribute__((no_sanitize("cfi")))` wrappers that force a real `blr`.
Those kernel functions have no `.cfi_jt` thunk because the kernel itself
does not call them indirectly. The wrappers avoid a `__cfi_slowpath` type
mismatch while preserving the correct shadow-call-stack prologue/epilogue.

### 5.4 Why not usermode-helper or KernelSU?

Two alternatives were investigated and rejected:

- **Usermode-helper forging**: `ghostlock-a17` and
  `Root-My-Galaxy-Payloads` forge `work_struct` plus `subprocess_info` to
  call `call_usermodehelper_exec_work`. This needs arbitrary pointer
  writes and/or a workqueue list walk; the 99491 primitive only writes
  eight bytes with a constrained value. On this device
  `CONFIG_STATIC_USERMODEHELPER=y` also fixes the helper path to a
  non-existent `/system/bin/umh/usermode-helper-replica`, and
  `call_usermodehelper_exec` applies DEFEX checks. Not viable here.
- **KernelSU 5.4**: `Root-My-Galaxy-Payloads` ships KernelSU modules for
  5.10, 5.15, 6.1, and 6.6, not 5.4. KMI compatibility is not portable
  across those versions, so a 5.4 build would still require the same
  kernel source/vermagic/CRC work. A minimal 5.4 KDP module was a smaller
  and more reliable step than porting all of KernelSU.

The final design therefore remains a small, task-scoped KDP module, not a
full KernelSU installation.

## 6. Building a 5.4 module on macOS

### 6.1 Source tree

Samsung's opensource portal blocks plain `curl` with a Cloudflare check,
but the same upload is mirrored on Archive.org. The working combination
was:

- `SM-G990B_16_Opensource.zip` — a full Linux 5.4.289 kernel tree
  (defconfig for `r9q`), and
- `G990U3_OIZK2_combined.zip` — a 49-file delta for the OIZK2 build.

The device's `/proc/config.gz` was used as the build configuration after
`olddefconfig`; only a few `CONFIG_*` symbols and compiler capability
probes differed. No Samsung source or firmware is redistributed in this
repository.

### 6.2 macOS host portability

The build ran on an Intel Mac with the Android NDK r30 clang 21 and an
aarch64 Linux target wrapper. Host tools (`modpost`, `kconfig`, etc.) were
built with the host Apple clang. Several small compatibility shims were
necessary: generated `asm/*` wrappers for missing `asm-generic` headers, a
self-contained `elf.h` assembled from NDK headers, skipping
`extract-cert` (no OpenSSL and no module signing), disabling
`CONFIG_HEADERS_INSTALL` because BSD `sed` fails in `headers_install`, and
a `uuid_t` rename for macOS's `sys/types.h` collision in `file2alias.c`.
These changes affect only the local build tree.

### 6.3 Vermagic, MODVERSIONS, and CFI

The device kernel expects exactly:

```
5.4.289-qgki-32192773-abG990U3UESOIZK2 SMP preempt mod_unload modversions aarch64
```

This was set through the generated `kernel.release`/`utsrelease.h`, not by
hand-patching `.modinfo` (though `.modinfo` is a NUL-separated string
section and can be patched if needed).

Samsung's source drop has no `Module.symvers`. The CRCs were reconstructed
from the device's `kernel.elf`: locate `__ksymtab_<symbol>` entries in
kallsyms (24-byte entries, alphabetical order), compute the matching index
in `__kcrctab`, and read the 32-bit CRC. The result was validated with
`genksyms` by compiling `kernel/module.o` and `kernel/printk/printk.o`;
for example `module_layout` is `0xd7250e17` and `printk` is `0xc5850110`,
matching the extracted table. The module's `__versions` section contains
the required CRCs.

CFI was checked empirically rather than assumed. The device kernel was
built with clang 11 and the module with clang 21, but the 64-bit CFI type
hashes for the types used here match:

- `int (void)` module init (`FivE`): `0x02b3a43e29242445`
- `work_func_t`: `0xaaf461adca6539ec`

The module's `__cfi_check` contains both type IDs and maps `init_module`
and `kdp_worker` correctly. Because the KDP helper functions have no CFI
thunks, the no-sanitize wrappers described in Section 5.3 are used.

### 6.4 Stack protector and structure offsets

The device kernel was produced with clang 11 and does not enable
`CONFIG_STACKPROTECTOR_PER_TASK`; it uses the global
`__stack_chk_guard`. `olddefconfig` on the newer tree enabled per-task
stack protection, which would emit `-mstack-protector-guard=sysreg` and
produce a module that does not match the device's stack layout. The
per-task block was disabled locally in `arch/arm64/Makefile` for the
module build, so the module uses the global canary.

`struct cred` was verified with `BUILD_BUG_ON` checks (`uid@0x04`,
`euid@0x14`, `cap_effective@0x38`, `security@0x78`, `user@0x80`,
`user_ns@0x88`, `group_info@0x90`, `sizeof=0xa8`). `task_struct` offsets
for `real_cred`/`cred` are 0x800/0x808, verified from the disassembly of
`commit_creds` in `kernel.elf`.

## 7. Boot-time automation

### 7.1 Where the chain has to run

The exploit must open `/dev/uhid` and read/write tracefs, which requires
the `shell` user's supplementary groups (`uhid`, `readtracefs`) and the
SELinux `shell` domain. An ordinary `untrusted_app` cannot. After a reboot
SELinux is Enforcing, so the chain must also begin by running
`poc_write_5.4` to set `selinux_enforcing=0`. That write is itself a CVE
primitive and needs the same shell context.

The device has no `com.sdet.fotaagent` package, so Shizuku-Next's Samsung
system-UID start path is unavailable. The automation therefore has two
actors:

1. **Shizuku-Next** (`moe.shizuku.privileged.api`, v14.0.46-next) runs as
   the shell user. It is configured with the built-in wireless-debugging
   start method, a saved device authorization, start-on-boot enabled, and
   the watchdog enabled. On boot it re-enables wireless debugging and
   starts `shizuku_server` (uid 2000) without a host.
2. **BootRoot** (`dev.local.bootroot`) is a small Android app that
   receives `BOOT_COMPLETED`. Because a long-running broadcast receiver is
   killed by Android's broadcast timeout, it immediately starts a
   `specialUse` foreground service (`BootService`). The service waits for
   the Shizuku binder, retries `checkSelfPermission()` to avoid the
   provider attach race (`Not an attached client`), and invokes
   `/data/local/tmp/auto_root_cmd.sh` through `Shizuku.newProcess`.

### 7.2 Shizuku-Next setup notes

The wireless-debugging GUI path enables the toggle through Developer
options and accepts "Allow always on this network"; writing
`adb_wifi_enabled` directly from a shell setting can be reverted by the
system on this build. Shizuku-Next's automatic authorization helper scans
the system Settings UI for English labels ("Wireless debugging", "Pair
device with pairing code"). On a Spanish device, setting only
`com.android.settings` to `en-US` with `cmd locale set-app-locales` lets
the helper complete, after which the per-app locale can be reset. The
saved authorization key makes subsequent boots unattended.

### 7.3 The boot script

`/data/local/tmp/auto_root_cmd.sh` redirects all output to
`/sdcard/auto_root_log.txt` and performs:

1. Wait up to 20 seconds for the boot load average to fall below 15.
2. Up to five attempts of `poc_write_5.4 --selinux-only
   --enforcing-global --spray 4096 --spread 300`, checking `getenforce ==
   Permissive` after each attempt.
3. Up to three attempts of `poc_capmod --write-caps
   --load-kdp-root /data/local/tmp/mod_kdp_root.ko --shell-cmd 'id;
   getenforce; sed -n "/^Uid:/p;/^Gid:/p;/^Cap/p" /proc/self/status; echo
   AUTO_ROOT_DONE'`, stopping once `/proc/modules` shows `mod_kdp_root`.

The 9-second evdev probe timeout and retries were added after early boot
tests failed with `no evdev node for anchor index 2285` while the system
was under heavy boot load; the original 3-second timeout was too short.

### 7.4 Timing, reliability, and observed failures

Successful boot runs logged:

- `boot_completed` 20:09:30 → `auto_root end` 20:10:24 (about 54 s)
- `boot_completed` 20:24:53 → `auto_root end` 20:25:56 (about 63 s)
- `boot_completed` 20:51:35 → `auto_root end` 20:52:27 (about 52 s)

The log ends with `uid=0(root)`, `Permissive`, full capabilities, and
`AUTO_ROOT_DONE` (`analysis/logs/s13_test_final_auto_root_log.txt`). A
manual "Run now" from a clean Enforcing state took about 32 seconds when
the load was low; the UI shows a Material 3 Expressive loading indicator
while it runs.

Failures encountered and fixed along the way are worth recording:

- **Short evdev timeout**: `poc_write_5.4` and `poc_capmod` originally used
  a 3-second wait for the wacom probe to create an evdev node; under boot
  load the node appeared later, producing `KASLR leak failed`. Both were
  rebuilt with 9-second timeouts, and the script retries.
- **Broadcast timeout**: an early BootRoot receiver waited inside
  `goAsync()` for the whole chain; Android's broadcast timeout killed the
  client and Shizuku terminated the remote process mid-script. Moving to a
  foreground service fixed the lifetime.
- **Incremental install crash**: installing the research APK with ADB's
  default incremental install path crashed `system_server` on this device
  (`Failure calling service package: Broken pipe`). `adb install
  --no-incremental -r` works reliably.
- **Deferred BOOT_COMPLETED after force-stop**: on Android 16, relaunching
  an app after `adb force-stop` delivers the pending boot broadcast, which
  starts `BootService` even when the Activity is opened manually. This is
  a system behavior, not a UI bug, and is documented for testers.

### 7.5 BootRoot UI

The manager app was rebuilt with Gradle 8.14 and Material Components
1.14.0 using `Theme.Material3Expressive.DynamicColors.DayNight.NoActionBar`.
The UI includes a status card (Shizuku running/stopped, auto-root
enabled/disabled, last result), a large `MaterialSwitch` for
`Auto-root on boot`, pill-shaped Run now / View log / Uninstall
everything buttons, a Material loading indicator, a scrollable log dialog
with Copy, Snackbars, a "Shizuku not running" banner with an Open Shizuku
button, and spring animations. The switch is stored in app-private
SharedPreferences; the boot service reads it before running. Dynamic color
works through Material's `DynamicColors` theme; on the Samsung test device
the system palette had to be refreshed through Samsung's color-palette
settings before the app's dynamic palette changed from blue/lavender to
orange/gold.

## 8. Final state, limitations, and responsible disclosure

### 8.1 What works

On the tested SM-G990U3 build:

- KASLR and `uhid_device` heap leaks work from the `shell` domain.
- The 8-byte UAF write works and can clear Samsung's global
  `selinux_enforcing`, turning SELinux Permissive without a panic.
- The capability-only `bprm->cred` patch gives the shell child
  `CAP_SYS_MODULE` while keeping uid 2000, surviving KDP/EL2.
- A minimal external module using `prepare_ro_creds` + `kdp_assign_pgd`
  plus DEFEX sync produces a `uid=0` process with full capabilities.
- `BootRoot` + Shizuku-Next re-applies the chain automatically at boot in
  about a minute.
- The bootloader stays locked, the device stays usable across reboots, and
  the observed Knox warranty bit remains `0x0`; `/system` and partitions
  are untouched.
- The manager app has an on/off toggle, manual Run now, log viewer, and a
  clean uninstall script.

### 8.2 What does not work, or remains limited

This is the honest part, and it matters more than the success output:

- **SELinux must be Permissive.** `selinux_capable` denies
  `CAP_SYS_MODULE` to the `shell` domain, so `finit_module` fails with
  `EPERM` while Enforcing. The chain flips the global enforcement switch
  first and leaves it Permissive. There is no working way in this chain to
  revert it from inside the root context.
- **The root credential is in `u:r:kernel:s0`.** With Enforcing active, a
  root shell inherits open file descriptors from `u:r:shell:s0`; SELinux
  denies `FD__USE` on those descriptors. Opening new file descriptors or a
  new PTY after the credential change allows basic I/O and builtins, but
  executing binaries from `/system/bin` fails (rc 127), creating files in
  `/data/local/tmp` gives `EACCES`, and writing to
  `/sys/fs/selinux/enforce` gives `EACCES`. A functional Enforcing shell
  would need a proper SELinux domain such as `u:r:ksu:s0` or a policy
  change, neither of which is implemented here.
- **No persistent root or `su` daemon.** The module lives in memory and is
  unloaded by reboot. The boot app re-applies the chain, but there is no
  KernelSU-style manager, su binary, or `/data/adb` installation. The
  process ends after verification.
- **Device and build specificity.** The offsets, module vermagic, CRCs,
  CFI type IDs, KDP addresses, and `selinux_enforcing` location are tied to
  `SM-G990U3` / `G990U3UESOIZK2` / Linux 5.4.289-qgki. Other builds require
  re-derivation from their own `kernel.elf` and firmware.
- **CVE dependency.** Both CVE-2026-98499 and CVE-2026-99491 are public;
  the target build lacks their fixes. A future Samsung update that includes
  the Wacom fixes will break the chain. The module also requires the
  kernel's module loader and the presence of `prepare_ro_creds` /
  `kdp_assign_pgd`; a device without KDP or with module loading disabled
  would need a different path.
- **Reliability.** The 99491 reclaim is probabilistic. The implementation
  verifies each write by residue and retries, but a missed reclaim can
  still panic on a bad object. Early boot load is the worst time for this,
  which is why the boot script waits for load averages to drop and retries.
  The boot trigger still assumes a boot window of roughly 50–65 seconds.
- **Uninstall test.** `scripts/uninstall_all.sh` is idempotent and printed
  each step, and its syntax was checked, but the full destructive uninstall
  was intentionally not executed during the final polish session; it is
  provided as a documented script to run on a device the owner is willing
  to reset.
- **Module build environment.** The module was built on macOS with shims
  for host headers and tools. A Linux host using the same Samsung source
  and toolchain is simpler; the shims are not included here because they
  are host-specific and the Samsung source tree is not redistributed.

### 8.3 Responsible disclosure

Both kernel vulnerabilities are public:

| CVE | Published (NVD) | NVD status at time of writing | Fix commits |
|---|---|---|---|
| CVE-2026-98499 | 2026-10-18 | Received; CVSS 3.1 8.1 HIGH | upstream `9aa237cf66495b2426ddde8532e9b08a0ed83aaa`; stable per NVD refs including `eaa7d29341ef4b91e84ad097562982288a7c376c` |
| CVE-2026-99491 | 2026-11-19 | Received | upstream `ef32877368a7013c060ef6bd03a30b6da2fe0c41`; 6.12 backport `1178927ffa54a1f9e52fa4e5974862023237fce6` |

The device's reported patch level is 2026-11-05 and the build does not
contain the fixes; both exploits were verified against it. The
Samsung-specific step — loading a minimal module with the capability-only
credential to call Samsung's own KDP API — is not a separate unpatched
memory-corruption 0-day; it is an abuse of an exposed vendor interface made
reachable by the public write primitive. No undisclosed kernel 0-day is
included in this repository. See `responsible_disclosure.md` for the full
disclosure record and links.

## 9. Related work

- **CVE-2026-98499 / CVE-2026-99491 upstream research** by `woshigenm`:
  the 6.12 and 5.15 PoCs and the analysis that identified the Wacom OOB
  read and sibling-`input_dev` UAF. The 5.4 ports in this repository are
  derived from those public works.
- **KernelSU** and **Root-My-Galaxy-Payloads**: the Samsung KDP/RKP/DEFEX
  patch shows the `prepare_ro_creds` + `kdp_assign_pgd` +
  `ksu_samsung_defex_sync_current` pattern used by this module.
- **S24U-99491-RootTimer** (`mense/S24U-99491-RootTimer`): a port of the
  same 99491 class to a newer Samsung kernel; it independently established
  that an identity-changing cred patch triggers KDP's EL2 `uid_checking`
  panic and that a capability-only patch avoids it.
- **ghostlock-a17** (`mobilehackinglab/ghostlock-a17`): a 6.12 Samsung
  research chain that uses usermode-helper forging. Its requirements (a
  full arbitrary read/write primitive) are why that route was rejected
  here.
- **Shizuku / Shizuku-Next** (`RikkaApps/Shizuku`,
  `rushiranpise/Shizuku-Next`): the ADB-shell IPC layer that lets a
  user-installed app execute a command in the `shell` domain, and its
  wireless-debugging start-on-boot path.
- **UniRoot-Next** (`MahanYTT/UniRoot-Next`) and community KernelSU
  payload projects: broader Samsung/GKI rooting managers; this work is not
  a drop-in replacement for them and is intentionally scoped to one 5.4
  device.
- **DirtyFrag** (`v4bel/dirtyfrag`) and other recent Android LPE research
  were consulted for background on allocator/primitive design.

## 10. Reproducibility and verification

The public repository contains only sanitized sources, analysis notes,
selected raw logs, and UI screenshots. It does not contain firmware,
`boot.img`, `kernel.elf`, Samsung source, prebuilt binaries, `.ko` files,
APKs, keystores, or signing passwords.

A high-level reproduction on an owned SM-G990U3 with the same build:

1. Extract the kernel from your own firmware copy and produce
   `kernel.elf`/`kallsyms` (tools such as `unpack_bootimg` and
   `vmlinux-to-elf`); derive the link-time symbols for your build.
2. Build `poc_leak_5.4` and verify the leak and slide from the `shell`
   domain.
3. Build `poc_write_5.4` and verify that `getenforce` changes to
   Permissive with the global `selinux_enforcing` target.
4. Obtain the matching Samsung 5.4.289 source tree and apply the OIZK2
   delta; build `mod_kdp_root.ko` with exact vermagic, reconstructed
   MODVERSIONS CRCs, and the CFI/stack-protector settings from Section 6.
5. Build `poc_capmod`; run it with the runtime addresses of
   `prepare_ro_creds`, `kdp_assign_pgd`, `put_cred`, `get_task_creds`, and
   `set_task_creds`; verify `uid=0` and capabilities.
6. Install Shizuku-Next, authorize it in wireless debugging, enable
   start-on-boot and watchdog.
7. Build and install `src/bootroot` with the same application ID or your
   own; grant it Shizuku API access; install it once and authorize it.
8. Place `auto_root_cmd.sh`, `mod_kdp_root.ko`, and the built PoCs in
   `/data/local/tmp`; test with the app's **Run now** from a clean Enforcing
   state first.
9. Reboot with the toggle enabled and check:
   `getenforce` == `Permissive`; `/proc/modules` contains `mod_kdp_root`;
   `/sdcard/auto_root_log.txt` contains `uid=0(root)` and
   `AUTO_ROOT_DONE`; BootRoot UI shows the completed status.
10. To remove the setup, review and run `scripts/uninstall_all.sh` from a
    root shell or with adb; it stops the app, uninstalls BootRoot and
    Shizuku-Next, removes work files and grants, disables wireless
    debugging, clears the relevant accessibility entry, attempts `rmmod`,
    and reboots.

Important checks for any reproduction: the module must be loaded only
after SELinux is Permissive; never use the identity-changing `bprm->cred`
patch (it can panic KDP's EL2 check); and expect a temporary loss of
wireless debugging/Shizuku startup if the system rejects direct setting
writes from shell. The app's Toggle OFF + reboot path is verified to skip
the chain (Enforcing, no module, no log), so the experiment can be left in
a non-root state between tests.

## 11. Future work

- **SELinux domain**: a proper `u:r:ksu:s0` or equivalent policy/domain is
  required for a root shell that still works under Enforcing and can
  execute system binaries. A minimal KDP module is a credential primitive,
  not a complete security-domain solution.
- **Persistent su/manager**: port a minimal KernelSU-compatible manager or
  daemon to 5.4 KDP once a working domain exists; keep the module small and
  avoid live text patching.
- **Portable module build**: automate the Samsung source/CRC/CFI pipeline
  for other 5.4 builds and explore a symbol-aware loader; the 5.4
  `Module.symvers` reconstruction from `kernel.elf` is a reusable technique.
- **Reliability**: reduce the boot-time boot window and reclaim variance
  with a safer allocator grooming strategy and deterministic evdev
  readiness detection; investigate pre-opening the required fds and
  minimizing the `auto_root_cmd.sh` retries.
- **Uninstall validation**: execute and document the full destructive
  uninstall on a disposable device; verify the final-state checklist in
  `analysis/sesion12_pulido_auto_root.md`.
- **Disclosure**: notify Samsung's security team of the KDP/KFD module-load
  behavior if vendor hardening is desired; the underlying memory-safety
  bugs are already public and fixed upstream.

## 12. References

1. NVD — CVE-2026-98499: <https://nvd.nist.gov/vuln/detail/CVE-2026-98499>
2. NVD — CVE-2026-99491: <https://nvd.nist.gov/vuln/detail/CVE-2026-99491>
3. Upstream CVE-2026-98499 PoC and analysis:
   <https://github.com/woshigenm/CVE-2026-98499>
4. Upstream CVE-2026-99491 PoC, EXP and analysis:
   <https://github.com/woshigenm/CVE-2026-99491>
5. Linux stable fix for CVE-2026-98499:
   <https://git.kernel.org/stable/c/9aa237cf66495b2426ddde8532e9b08a0ed83aaa>
6. Linux stable fix for CVE-2026-99491:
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
