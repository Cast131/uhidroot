# Avisos y atribución de terceros

Este repositorio contiene código de investigación derivado de, o dependiente
de, proyectos de terceros. No se redistribuye firmware, código fuente de
Samsung, `.ko` precompilados, APKs, keystores ni binarios upstream.

## CVE-2026-98499 (MIT)

- Upstream: `woshigenm/CVE-2026-98499` — <https://github.com/woshigenm/CVE-2026-98499>
- Licencia: MIT, Copyright (c) 2026 woshigenm.
- Archivos derivados: `src/poc_leak_5.4/poc.c` (adaptación de offsets 5.4 y
  cálculo de slide con thunk CFI; se conserva el aviso de copyright
  upstream).
- Texto de licencia: [LICENSES/MIT-CVE-2026-98499.txt](LICENSES/MIT-CVE-2026-98499.txt).

## CVE-2026-99491 (GPL-2.0-only)

- Upstream: `woshigenm/CVE-2026-99491` — <https://github.com/woshigenm/CVE-2026-99491>
- Licencia: GPL-2.0-only, Copyright (C) 2026 woshigenm.
- Archivos derivados:
  - `src/poc_write_5.4/selinux_only.c` (adaptación 5.4 de la primitiva de
    escritura y driver selinux-only)
  - `src/poc_capmod/caponly.c` (adaptación 5.4 del pivote de credencial
    capability-only y loader de módulo)
- Texto de licencia: [LICENSE](LICENSE) (GPL-2.0). Los archivos derivados
  llevan cabeceras SPDX GPL-2.0-only y atribución.

## Módulo de kernel

- `src/mod_kdp_root/mod_kdp_root.c` es código original de este proyecto,
  bajo GPL-2.0; `MODULE_LICENSE("GPL")` es necesario para compatibilidad
  con módulos del kernel Linux. El diseño sigue el patrón público de KDP
  de Samsung documentado en KernelSU y `Root-My-Galaxy-Payloads`; no se
  incluye código de KernelSU.

## App Android BootRoot

- `src/bootroot/` es código original de este proyecto, bajo GPL-2.0.
- Dependencias de build/runtime descargadas por Gradle (no empaquetadas en
  este repositorio): Material Components for Android 1.14.0, AndroidX
  AppCompat 1.7.1, AndroidX Core 1.16.0, AndroidX DynamicAnimation 1.1.0,
  Shizuku API y Provider 13.1.5. Esos proyectos se distribuyen bajo sus
  propias licencias (principalmente Apache-2.0 para AndroidX/Material
  Components y Apache-2.0 para Shizuku API; consulta sus repositorios para
  los avisos exactos).
- El Gradle wrapper (`gradlew`, `gradlew.bat`, `gradle/wrapper/*`) es de
  Gradle, bajo licencia Apache-2.0.

## Referenciados pero no redistribuidos

Los siguientes proyectos de la comunidad se consultaron solo para
diseño/contexto; su código y binarios no se incluyen:

- KernelSU — <https://github.com/tiann/KernelSU> (GPL-3.0)
- Root-My-Galaxy-Payloads — <https://github.com/BuSung-dev/Root-My-Galaxy-Payloads>
- S24U-99491-RootTimer — <https://github.com/mense/S24U-99491-RootTimer>
- ghostlock-a17 — <https://github.com/mobilehackinglab/ghostlock-a17>
- Shizuku — <https://github.com/RikkaApps/Shizuku> y Shizuku-Next —
  <https://github.com/rushiranpise/Shizuku-Next> (Apache-2.0)
- UniRoot-Next — <https://github.com/MahanYTT/UniRoot-Next>
- dirtyfrag — <https://github.com/v4bel/dirtyfrag>

## Nota de licencia

La licencia permisiva recomendada para código original clean-room sería
MIT o Apache-2.0. Este repositorio en conjunto es GPL-2.0 porque
`src/poc_write_5.4` y `src/poc_capmod` son obras derivadas del repositorio
GPL-2.0-only de CVE-2026-99491. La parte MIT de CVE-2026-98499 sigue
siendo compatible con GPL-2.0 y su aviso se reproduce en
`LICENSES/MIT-CVE-2026-98499.txt`. Quien reutilice solo el código original
de BootRoot/módulo/leak debe revisar los avisos y elegir una licencia
compatible para su propio trabajo clean-room.
