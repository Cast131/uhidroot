# poc_leak_5.4

Port of the CVE-2026-98499 proof of concept to the SM-G990U3 5.4.289-qgki
kernel (build `G990U3UESOIZK2`). The original PoC is MIT-licensed
(`woshigenm/CVE-2026-98499`); the 5.4 offsets and the CFI-thunk slide
calculation are adapted here.

It leaks `uhid_device` and the KASLR slide via the wacom pen-serial OOB read
(the `waitq.head.next` and `worker.func` fields are exposed through
`MSC_SERIAL`). It is read-only and does not escalate privileges.

Build with the Android NDK clang wrapper (`aarch64-linux-android34-clang`);
see `../../docs/writeup.md` for the 5.4 offset table and runtime usage.
