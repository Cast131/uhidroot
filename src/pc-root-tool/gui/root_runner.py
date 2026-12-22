# SPDX-License-Identifier: GPL-2.0-only
"""Subprocess bridge between the GUI and pc-root-tool/root.py.

The GUI never rewrites root.py. In development RootRunner runs root.py with
the current Python interpreter; in a PyInstaller bundle it re-invokes the
bundle executable with --root-cli, which main.py maps to runpy.run_path().
"""

import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path


class DeviceError(Exception):
    pass


class RunnerError(Exception):
    pass


def resource_base():
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS"))
    return Path(__file__).resolve().parent


def asset_path(name):
    return resource_base() / "assets" / name


def find_root_py():
    env = os.environ.get("UHIDROOT_ROOT_PY")
    if env and Path(env).is_file():
        return Path(env)
    if getattr(sys, "frozen", False):
        candidates = [
            resource_base() / "pc-root-tool" / "root.py",
            resource_base() / "root.py",
        ]
    else:
        here = Path(__file__).resolve().parent
        candidates = [
            here.parent / "root.py",
            here.parent.parent / "root.py",
        ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def bundled_adb_path():
    if sys.platform == "darwin":
        names = ["adb-macos"]
    elif sys.platform.startswith("win"):
        names = ["adb-windows.exe", "adb.exe"]
    else:
        names = ["adb-linux", "adb"]
    for n in names:
        p = asset_path(n)
        if p.is_file():
            try:
                if not os.access(str(p), os.X_OK):
                    os.chmod(str(p), 0o755)
            except OSError:
                pass
            return p
    return None


def system_adb_path():
    found = shutil.which("adb")
    if found:
        return Path(found)
    for env_name in ("ANDROID_HOME", "ANDROID_SDK_ROOT", "ANDROID_SDK"):
        root = os.environ.get(env_name)
        if not root:
            continue
        exe = "adb.exe" if sys.platform.startswith("win") else "adb"
        p = Path(root) / "platform-tools" / exe
        if p.is_file() and os.access(str(p), os.X_OK):
            return p
    return None


def resolve_adb(mode="Auto", manual_path=None):
    if mode == "Manual":
        if not manual_path:
            raise RunnerError("No se ha seleccionado un binario adb (Browse adb).")
        p = Path(manual_path).expanduser()
        if not p.is_file() or not os.access(str(p), os.X_OK):
            raise RunnerError("El adb seleccionado no es ejecutable: %s" % manual_path)
        return p
    if mode == "Sistema":
        p = system_adb_path()
        if not p:
            raise RunnerError(
                "adb no está en PATH (ni en ANDROID_HOME/ANDROID_SDK_ROOT). "
                "Usa «Del bundle» o Browse adb."
            )
        return p
    if mode == "Del bundle":
        p = bundled_adb_path()
        if not p:
            raise RunnerError("Este build no incluye adb en el bundle; usa Browse adb.")
        return p
    # Auto: system first, then bundle
    p = system_adb_path()
    if p:
        return p
    p = bundled_adb_path()
    if p:
        return p
    raise RunnerError(
        "adb no encontrado en PATH ni en el bundle. Usa Browse adb para seleccionarlo."
    )


def parse_adb_devices(adb_path, timeout=12):
    try:
        proc = subprocess.run(
            [str(adb_path), "devices", "-l"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise RunnerError("`adb devices -l` tardó demasiado")
    except OSError as exc:
        raise RunnerError("No se pudo ejecutar adb: %s" % exc)
    if proc.returncode != 0:
        raise RunnerError("`adb devices -l` falló: %s" % (proc.stderr or proc.stdout).strip())
    devices = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            devices.append({"serial": parts[0], "state": parts[1], "desc": " ".join(parts[2:])})
    return devices


def detect_serial(adb_path, timeout=12):
    devices = parse_adb_devices(adb_path, timeout=timeout)
    ready = [d for d in devices if d["state"] == "device"]
    if not ready:
        bad = [d for d in devices if d["state"] in ("unauthorized", "offline")]
        if bad:
            raise DeviceError(
                "Dispositivo %s; desbloquea el teléfono y acepta la depuración USB."
                % bad[0]["state"]
            )
        raise DeviceError("Conecta el teléfono con depuración USB activada.")
    if len(ready) == 1:
        return ready[0]["serial"]
    usb = [d for d in ready if "usb:" in d["desc"]]
    if len(usb) == 1:
        return usb[0]["serial"]
    raise DeviceError("Varios dispositivos conectados; desconecta uno o usa --serial.")


def hide_serial(serial, show_serial=False):
    if not serial:
        return "—"
    if show_serial:
        return serial
    return "REDACTED"


def redact_text(text, serial, show_serial=False):
    if show_serial or not serial or not text:
        return text
    return text.replace(serial, "<serial>")


class RootRunner:
    def __init__(
        self,
        serial,
        adb_path=None,
        mode="run",
        root_py=None,
        event_queue=None,
        show_serial=False,
        extra_args=None,
    ):
        self.serial = serial
        self.adb_path = str(adb_path) if adb_path else None
        self.mode = mode
        self.root_py = Path(root_py) if root_py else find_root_py()
        self.event_queue = event_queue or queue.Queue()
        self.show_serial = show_serial
        self.extra_args = list(extra_args or [])
        self.proc = None
        self.thread = None
        self._current_step = None
        self._step_done = True
        self._stop_requested = False

    def build_command(self):
        if not self.root_py or not Path(self.root_py).is_file():
            raise RunnerError("root.py no encontrado; usa Browse root.py.")
        args = [self.mode]
        if self.serial:
            args += ["--serial", self.serial]
        if self.adb_path:
            args += ["--adb-path", self.adb_path]
        args.append("--verbose")
        args += self.extra_args
        env = os.environ.copy()
        if getattr(sys, "frozen", False):
            env["UHIDROOT_ROOT_PY"] = str(self.root_py)
            cmd = [sys.executable, "--root-cli"] + args
        else:
            cmd = [sys.executable, str(self.root_py)] + args
        return cmd, env

    def _emit(self, event):
        try:
            self.event_queue.put(event)
        except Exception:
            pass

    def start(self):
        cmd, env = self.build_command()
        popen_kwargs = dict(
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            cwd=str(Path(self.root_py).parent),
            env=env,
        )
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        else:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        self.proc = subprocess.Popen(cmd, **popen_kwargs)
        self._stop_requested = False
        self.thread = threading.Thread(target=self._reader, daemon=True)
        self.thread.start()
        return self.proc

    def _handle_line(self, line):
        self._emit({"type": "log_line", "line": line})
        m = re.match(r"^\s*\[\*\]\s+Step\s+(\d+):\s*(.*)$", line)
        if m:
            self._current_step = int(m.group(1))
            self._step_done = False
            self._emit(
                {
                    "type": "step_start",
                    "step": self._current_step,
                    "title": m.group(2).strip(),
                }
            )
            return
        if self._current_step is not None and not self._step_done:
            m = re.match(r"^\s*(OK|FAIL|WARN|SKIP):\s*(.*)$", line)
            if m:
                status = m.group(1)
                detail = m.group(2).strip()
                self._step_done = True
                if status == "FAIL":
                    self._emit(
                        {
                            "type": "step_fail",
                            "step": self._current_step,
                            "detail": detail,
                        }
                    )
                else:
                    self._emit(
                        {
                            "type": "step_ok",
                            "step": self._current_step,
                            "status": status,
                            "detail": detail,
                        }
                    )

    def _reader(self):
        rc = 1
        try:
            if self.proc and self.proc.stdout:
                for raw in self.proc.stdout:
                    if self._stop_requested:
                        break
                    line = raw.rstrip("\r\n")
                    self._handle_line(line)
            rc = self.proc.wait() if self.proc else 1
        except Exception as exc:
            self._emit({"type": "log_line", "line": "FAIL: runner error: %s" % exc})
            rc = 1
        finally:
            if self._stop_requested and rc == 0:
                rc = 130
            self._emit({"type": "done", "exit_code": rc, "stopped": self._stop_requested})

    def is_running(self):
        return self.proc is not None and self.proc.poll() is None

    def stop(self):
        self._stop_requested = True
        proc = self.proc
        if not proc or proc.poll() is not None:
            return
        self._signal_proc(proc, signal.SIGTERM if os.name == "posix" else None)
        threading.Thread(target=self._escalate, args=(proc,), daemon=True).start()

    def _signal_proc(self, proc, sig):
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), sig or signal.SIGTERM)
            else:
                proc.terminate()
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass

    def _escalate(self, proc):
        for _ in range(20):
            if proc.poll() is not None:
                return
            time.sleep(0.1)
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


class UninstallRunner:
    """Runs the bundled uninstall_all.sh over ADB (full removal + reboot)."""

    def __init__(self, serial, adb_path, script_path, event_queue=None, show_serial=False):
        self.serial = serial
        self.adb_path = str(adb_path)
        self.script_path = Path(script_path)
        self.event_queue = event_queue or queue.Queue()
        self.show_serial = show_serial
        self.proc = None
        self.thread = None
        self._stop_requested = False

    def _emit(self, event):
        try:
            self.event_queue.put(event)
        except Exception:
            pass

    def start(self):
        self._stop_requested = False
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        return self

    def is_running(self):
        return self.thread is not None and self.thread.is_alive()

    def _run_cli(self, args):
        cmd = [self.adb_path, "-s", self.serial] + args
        popen_kwargs = dict(
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        else:
            popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
        self.proc = subprocess.Popen(cmd, **popen_kwargs)
        try:
            if self.proc.stdout:
                for raw in self.proc.stdout:
                    if self._stop_requested:
                        break
                    self._emit({"type": "log_line", "line": raw.rstrip("\r\n")})
            return self.proc.wait()
        finally:
            self.proc = None

    def _run(self):
        rc = 1
        try:
            self._emit({"type": "log_line", "line": "[*] Uninstall everything: subiendo uninstall_all.sh"})
            rc = self._run_cli(["push", str(self.script_path), "/data/local/tmp/uninstall_all.sh"])
            if self._stop_requested:
                rc = 130
            elif rc == 0:
                self._emit({"type": "log_line", "line": "[*] Ejecutando uninstall_all.sh --no-reboot"})
                rc = self._run_cli(["shell", "sh /data/local/tmp/uninstall_all.sh --no-reboot"])
                if rc == 0 and not self._stop_requested:
                    self._emit({"type": "log_line", "line": "[*] Uninstall completado; reiniciando dispositivo..."})
                    rc = self._run_cli(["reboot"])
        except Exception as exc:
            self._emit({"type": "log_line", "line": "FAIL: uninstall error: %s" % exc})
            rc = 1
        finally:
            if self._stop_requested and rc == 0:
                rc = 130
            self._emit({"type": "done", "exit_code": rc, "stopped": self._stop_requested})

    def stop(self):
        self._stop_requested = True
        proc = self.proc
        if not proc or proc.poll() is not None:
            return
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            else:
                proc.terminate()
        except Exception:
            try:
                proc.terminate()
            except Exception:
                pass
