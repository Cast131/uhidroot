# poc_leak_5.4

Port del proof of concept de CVE-2026-98499 al kernel 5.4.289-qgki del
SM-G990U3 (build `G990U3UESOIZK2`). El PoC original es MIT
(`woshigenm/CVE-2026-98499`); aquí se adaptan los offsets de 5.4 y el
cálculo del slide con thunk CFI.

Hace leak de `uhid_device` y del slide KASLR mediante el OOB read del
pen-serial de Wacom (los campos `waitq.head.next` y `worker.func` se
exponen mediante `MSC_SERIAL`). Es read-only y no escala privilegios.

Compila con el wrapper clang del Android NDK
(`aarch64-linux-android34-clang`); consulta `../../docs/writeup.md` para la
tabla de offsets 5.4 y el uso en runtime.
