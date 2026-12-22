# uhidroot GUI — UI de escritorio (CustomTkinter + PyInstaller)

Interfaz gráfica para `pc-root-tool/root.py` en macOS, Linux y Windows
(empaquetado con PyInstaller). La UI **no reescribe ni modifica `root.py`**:
lo ejecuta como subproceso (en desarrollo con el intérprete Python; en el
bundle con el modo interno `--root-cli` → `runpy.run_path`), consume los
eventos por una `queue.Queue` con `after(50, ...)` y muestra estado,
progreso, log en tiempo real y diálogos de confirmación.

## Requisitos

- **Python 3.12+ con Tk 8.6 o superior** recomendado en macOS. El Python 3.9
  del sistema en macOS 26 trae Tk 8.5, que no dibuja correctamente los
  Labels/Canvas de CustomTkinter (la ventana se ve vacía); con Tk 9.0
  (Python 3.12) funciona correctamente. En Linux/Windows, Python 3.8+ con
  Tk 8.6+.
- Dependencias Python (ver `requirements.txt`):
  - `customtkinter>=5.2.0`
  - `pillow>=10.0`
  - `pyinstaller>=6.0` (solo para construir el bundle)
- `adb` en `PATH`, o seleccionar el `adb` del bundle (`assets/adb-macos`,
  incluido para macOS universal x86_64/arm64), o elegir uno con **Browse
  adb** (modo Manual).
- Para reconstruir los iconos `.icns` en macOS: Xcode Command Line Tools
  (`iconutil`). Los iconos ya están en `assets/`.
- Dispositivo SM-G990U3 con depuración USB activada y pantalla desbloqueada.

## Uso en desarrollo

```bash
cd pc-root-tool/gui
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python3 main.py
python3 main.py --serial <id> --adb-path /ruta/a/adb --show-serial
```

Opciones de la GUI:

- `--serial <id>`: serial ADB (si no se pasa se autodetecta; si hay varios
  dispositivos se elige el único USB o se pide `--serial` en `root.py`).
- `--adb-path <ruta>`: fuerza un binario `adb` (modo Manual).
- `--show-serial`: muestra el serial sin redactar. Por defecto el serial se
  muestra como `REDACTED` y se redacta en los logs (`<serial>`).

### Qué hace la UI

- **ADB**: selector `Auto` / `Sistema` / `Del bundle` / `Manual` + **Browse
  adb**; muestra el origen (`auto (adb)`, `manual (adb)`, etc.) sin rutas
  locales. Si no hay `adb`, el estado pasa a error con indicación de usar
  **Del bundle** o **Browse adb**.
- **StatusCard**: indicador ● (verde = limpio/Enforcing, amarillo = rooteado,
  rojo = error/sin dispositivo), estado, serial (redactado por defecto),
  fingerprint, parche y SELinux; botón **Refrescar** que relanza `doctor` en
  background.
- **Acciones**:
  - **▶ EJECUTAR ROOT**: confirmación con dispositivo/serial/fingerprint/
    parche/SELinux; lanza `root.py run`; deshabilitado mientras corre.
  - **Doctor**: ejecuta `root.py doctor` y muestra el log.
  - **Cleanup**: confirmación; ejecuta `root.py cleanup` (detiene daemon,
    desmonta bind mounts, borra copia sombra/payloads; no desinstala
    BootRoot/Shizuku).
  - **Uninstall everything**: doble confirmación con aviso de que ejecuta
    `assets/uninstall_all.sh`, desinstala BootRoot y Shizuku-Next y reinicia
    el dispositivo.
- **ProgressBar**: 7 segmentos (pasos 1–7) + texto `Paso N/7: descripción` y
  porcentaje; parsea `[*] Step N:` y `OK:`/`FAIL:` de la salida verbose.
- **LogView**: texto monoespaciado con colores (OK verde, FAIL rojo, `[+]`
  azul, `[*]` gris), auto-scroll mientras corre, **Copy Log** y **Save Log**
  (archivo con timestamp).
- **Footer**: versión, enlace a `github.com/Cast131/uhidroot` y **About**
  con limitaciones, disclaimer y créditos.
- **Errores**: si falta `root.py`, barra roja con **Browse root.py**; si
  falta `adb`, error + **Browse adb**; sin dispositivo muestra “Conecta el
  teléfono con depuración USB activada”; si `root.py` falla en preflight, el
  log muestra el error y se sugiere **Doctor**.
- **Cierre limpio**: `WM_DELETE_WINDOW`, `SIGTERM` y `SIGINT` detienen el
  proceso hijo (SIGTERM al grupo de procesos y SIGKILL de respaldo tras 2 s);
  no quedan `root.py`/`adb` huérfanos.

## Build con PyInstaller

```bash
cd pc-root-tool/gui
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python3 build.py --clean
```

`build.py` ejecuta PyInstaller en modo `--onedir --windowed` con:

- `root.py` → `pc-root-tool/root.py`
- `payloads/` → `pc-root-tool/payloads/`
- `gui/assets/` → `assets/` (incluye `adb-macos`, iconos, banner, capturas y
  `uninstall_all.sh`)
- `--collect-data customtkinter`
- icono `assets/icon.icns` (macOS) / `assets/icon.ico` (Windows)
- bundle id `com.cast131.uhidroot`
- versión `1.0` en `Info.plist` y re-firma ad-hoc (`codesign --sign -`)

Salida macOS: **`dist/uhidroot.app`** (en la prueba: **52 MB**; el bundle no
se commitea a Git). El `adb` incluido en `assets/adb-macos` es el binario
universal de Android SDK Platform-Tools (Apache-2.0) y se usa en modo
`Auto` cuando no hay `adb` en `PATH`, o al elegir **Del bundle**.

### Doble clic y Gatekeeper

En la build local el `.app` se firma ad-hoc y se abre con doble clic desde
Finder (`open dist/uhidroot.app` verificado; proceso y ventana
`uhidroot`). Para distribuir fuera de tu Mac, Apple Gatekeeper exige
firma Developer ID y notarización; el bundle ad-hoc puede mostrar advertencia
o ser translocado a solo lectura al descargarse de Internet:

```bash
codesign --deep --force --options runtime \
  --sign "Developer ID Application: TU NOMBRE (TEAMID)" dist/uhidroot.app
ditto -c -k --keepParent dist/uhidroot.app dist/uhidroot.zip
xcrun notarytool submit dist/uhidroot.zip --keychain-profile PERFIL --wait
xcrun stapler staple dist/uhidroot.app
```

Nota: si macOS transloca el `.app` en solo lectura, `root.py` puede fallar
al crear `pc-root-tool/logs` dentro del bundle; para distribución, firmar,
notarizar y/o ejecutar desde una ubicación escribible. No se commitea el
bundle `.app`; para compartirlo usar GitHub Releases con el `.zip`.

## Tests realizados en macOS (2026-12-21)

Probado en macOS 26.7.3 (Intel x86_64) con Python 3.12.16 / Tk 9.0,
CustomTkinter 6.0.0, PyInstaller 6.22.3 y un SM-G990U3 real:

- **Test 1 (idle, dispositivo limpio)**: estado verde “Limpio — listo para
  root”, serial `REDACTED`, fingerprint/build y parche 2026-11-05,
  SELinux Enforcing. Auto-detección de adb/serial correcta.
- **Test 2 (Doctor)**: log con `== fingerprint ==`, `== security_patch ==`,
  `== selinux ==`, etc.; serial redactado (`<serial>`), sin fuga del serial
  real.
- **Test 3 (EJECUTAR ROOT)**: confirmación → pasos 1–7 con barra de progreso
  avanzando (capturas running), log en tiempo real, ambos Root Checker PASS
  (`joeykrim=PASS, iboalali=PASS`), `ROOT OK`, 100%, estado amarillo “Root
  activo (Permisivo)” y SELinux Permissive. Duración ~60 s en la prueba GUI.
- **Test 4 (Cleanup)**: confirmación → log de `root.py cleanup`; verificado
  en dispositivo: `/system/bin/su` ausente, copia sombra ausente, payload
  `su` ausente, socket ausente; BootRoot/Shizuku no se tocaron.
- **Test 5 (About)**: diálogo con banner, versión 1.0, limitaciones
  (Permissive, dependencia de parche/CVE, KDP/DEFEX, daemon sin allowlist,
  `su` sin estado, Knox, cleanup y payloads), disclaimer y créditos.
- **Test 6 (cierre durante operación)**: con un `root.py` lento simulado,
  cerrar la app mata el proceso hijo y su grupo (`child alive after close:
  False`, sin scripts huérfanos).
- **Estado de error**: con un `adb` falso sin dispositivos, StatusCard roja
  “Sin dispositivo” + “Conecta el teléfono con depuración USB activada.”
- **Bundle**: `uhidroot --root-cli --dry-run` rc=0, `uhidroot --root-cli
  doctor` rc=0, `open dist/uhidroot.app` arranca proceso y ventana, y
  `quit` cierra limpio; `Info.plist` versión 1.0, bundle id
  `com.cast131.uhidroot`, tamaño 52 MB.
- **Final del dispositivo**: BootRoot restaurado y auto-root verificado
  (`Permissive`, `mod_kdp_root`, daemon `su`, `/system/bin/su -c id` →
  `uid=0`, `AUTO_ROOT_DONE`).

Logs de tests en `test_logs/` (privados); capturas en
`assets/screenshots/`.

## Capturas

| Idle (limpio) | Running (paso 5/7) |
|---|---|
| ![Idle](assets/screenshots/idle.png) | ![Running](assets/screenshots/running.png) |
| **Success (Root OK)** | **Error (sin dispositivo)** |
| ![Success](assets/screenshots/success.png) | ![Error](assets/screenshots/error.png) |

![About](assets/screenshots/about.png)

## Limitaciones

- **Tk antiguo en macOS**: el Python 3.9/Tk 8.5 del sistema no renderiza
  CustomTkinter; usar Python 3.12+ con Tk 8.6/9.0 o el bundle. El bundle
  actual es x86_64 macOS (Python standalone x86_64 + Tk 9.0); para Apple
  Silicon hay que reconstruir con un Python arm64 con Tk 8.6+.
- **Mismas limitaciones de la cadena**: requiere CVE-2026-98499 /
  CVE-2026-99491 sin parchear, KDP/DEFEX de este build, deja SELinux
  Permissive, root efímero en memoria, `u:r:kernel:s0`, daemon `su` sin
  allowlist y `su` interactivo sin estado. No modifica `/system` de forma
  persistente, pero puede bloquear el dispositivo o provocar panic si falla
  el reclaim.
- **Cleanup borra los payloads** de `/data/local/tmp`: tras Cleanup + reboot
  el auto-root de BootRoot no tendrá `auto_root_cmd.sh`/binarios hasta que
  se vuelva a ejecutar `root.py`/la GUI (que los empuja de nuevo). Cleanup no
  desinstala BootRoot ni Shizuku; requiere reboot para limpiar
  módulo/credenciales/Permissive.
- **Uninstall everything** tiene doble confirmación y se ha revisado, pero
  **no se probó destructivamente** durante esta sesión (desinstala BootRoot
  y Shizuku-Next y reinicia).
- **Root Checker por UI** es best-effort (versión/idioma/resolución de la
  app); el paso 6 de `root.py` ya verifica `su -c id` → uid=0.
- **Distribución macOS**: firma ad-hoc; para evitar Gatekeeper/notarización
  y la translocación de solo lectura, firmar con Developer ID y notarizar.
  El `.app` no se commitea; se distribuye aparte (GitHub Releases).
- **Plataformas**: probado en macOS x86_64; el código usa APIs portables
  (CustomTkinter/PyInstaller/Tk) pero Windows/Linux no se probaron en esta
  sesión. `adb-macos` solo sirve en macOS; en otras plataformas usar `adb`
  del sistema o Browse.
