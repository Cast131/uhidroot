#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Desktop GUI for pc-root-tool (CustomTkinter + PyInstaller friendly)."""

import argparse
import os
import queue
import re
import runpy
import signal
import sys
import threading
import time
import webbrowser
from pathlib import Path

import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog
from PIL import Image, ImageTk

import theme
from theme import COLORS, SPACING
from widgets import (
    ActionButton,
    AboutDialog,
    ConfirmDialog,
    LogView,
    ProgressBar,
    StatusCard,
)
from root_runner import (
    DeviceError,
    RootRunner,
    RunnerError,
    UninstallRunner,
    asset_path,
    detect_serial,
    find_root_py,
    hide_serial,
    redact_text,
    resolve_adb,
)


def _ensure_stdio_for_cli():
    if sys.stdout is None:
        try:
            sys.stdout = os.fdopen(os.dup(1), "w", buffering=1, encoding="utf-8", errors="replace")
        except OSError:
            pass
    if sys.stderr is None:
        try:
            sys.stderr = os.fdopen(os.dup(2), "w", buffering=1, encoding="utf-8", errors="replace")
        except OSError:
            pass


def run_root_cli():
    """Frozen-app bridge: run bundled/selected root.py as a CLI subprocess."""
    _ensure_stdio_for_cli()
    root_py = os.environ.get("UHIDROOT_ROOT_PY")
    if not root_py:
        found = find_root_py()
        if not found:
            print("FAIL: root.py not found in bundle", file=sys.stderr)
            return 1
        root_py = str(found)
    idx = sys.argv.index("--root-cli")
    sys.argv = [root_py] + sys.argv[idx + 1:]
    runpy.run_path(root_py, run_name="__main__")
    return 0


class RootToolApp(ctk.CTk):
    def __init__(self, serial=None, adb_path=None, show_serial=False):
        ctk.set_appearance_mode("dark")
        super().__init__(fg_color=COLORS["bg"])
        self.serial_override = serial
        self.serial_target = serial
        self.detected_serial = None
        self.show_serial = bool(show_serial)
        self.manual_adb = adb_path
        self.adb_path = None
        self.root_py = find_root_py()
        self.busy = False
        self.active_runner = None
        self.active_queue = None
        self.active_kind = None
        self.current_op_lines = []
        self.doctor_show_log = False
        self.pending_action = None
        self.device_info = {
            "serial": None,
            "fingerprint": "—",
            "patch": "—",
            "selinux": "—",
            "modules": "",
            "sysbin_su": "",
        }
        self._closing = False

        self.title(theme.APP_TITLE)
        self.geometry("900x700")
        self.minsize(700, 550)
        self.resizable(True, True)
        self._center(900, 700)
        self._set_window_icon()

        self.adb_mode_var = tk.StringVar(value="Manual" if adb_path else "Auto")
        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

        self.after(50, self._poll_events)
        self.after(250, self._initial_refresh)

    # ------------------------------------------------------------------ UI
    def _center(self, w, h):
        try:
            sw = self.winfo_screenwidth()
            sh = self.winfo_screenheight()
            x = max(0, (sw - w) // 2)
            y = max(0, (sh - h) // 3)
            self.geometry("%dx%d+%d+%d" % (w, h, x, y))
        except tk.TclError:
            pass

    def _set_window_icon(self):
        icon_png = asset_path("icon.png")
        if icon_png.is_file():
            try:
                self._icon_img = ImageTk.PhotoImage(Image.open(icon_png).resize((128, 128)))
                self.iconphoto(True, self._icon_img)
            except Exception:
                pass
        if sys.platform.startswith("win"):
            icon_ico = asset_path("icon.ico")
            if icon_ico.is_file():
                try:
                    self.iconbitmap(str(icon_ico))
                except Exception:
                    pass

    def _build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        root = ctk.CTkFrame(self, fg_color="transparent")
        root.grid(row=0, column=0, sticky="nsew", padx=18, pady=14)
        root.grid_columnconfigure(0, weight=1)
        root.grid_rowconfigure(7, weight=1)
        self.root_frame = root

        # Header
        header = ctk.CTkFrame(root, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, SPACING["sm"]))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            header,
            text="uhidroot",
            font=theme.font(26, "bold"),
            text_color=COLORS["text_strong"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")
        ctk.CTkLabel(
            header,
            text="SM-G990U3 · G990U3UESOIZK2 · Linux 5.4.289-qgki · One UI 8 / Android 16",
            font=theme.font(11),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=1, column=0, sticky="w")
        ctk.CTkLabel(
            header,
            text="v%s" % theme.APP_VERSION,
            font=theme.mono_font(11, "bold"),
            text_color=COLORS["dim"],
        ).grid(row=0, column=1, rowspan=2, sticky="e")

        # ADB toolbar
        toolbar = ctk.CTkFrame(
            root,
            fg_color=COLORS["surface"],
            corner_radius=16,
            border_width=1,
            border_color=COLORS["border"],
        )
        toolbar.grid(row=1, column=0, sticky="ew", pady=(0, SPACING["sm"]))
        toolbar.grid_columnconfigure(2, weight=1)
        ctk.CTkLabel(
            toolbar,
            text="ADB",
            font=theme.font(11, "bold"),
            text_color=COLORS["dim"],
        ).grid(row=0, column=0, padx=(SPACING["md"], SPACING["sm"]), pady=SPACING["sm"])
        self.adb_seg = ctk.CTkSegmentedButton(
            toolbar,
            values=["Auto", "Sistema", "Del bundle", "Manual"],
            variable=self.adb_mode_var,
            command=self._on_adb_mode_change,
            font=theme.font(11, "bold"),
            height=30,
            corner_radius=14,
            selected_color=COLORS["green"],
            selected_hover_color=COLORS["green_hover"],
            unselected_color=COLORS["surface2"],
            unselected_hover_color=COLORS["surface3"],
            text_color=COLORS["text"],
        )
        self.adb_seg.grid(row=0, column=1, padx=(0, SPACING["sm"]), pady=SPACING["sm"], sticky="w")
        self.adb_status_label = ctk.CTkLabel(
            toolbar,
            text="ADB: detectando…",
            font=theme.mono_font(10),
            text_color=COLORS["muted"],
            anchor="w",
        )
        self.adb_status_label.grid(row=0, column=2, padx=SPACING["sm"], pady=SPACING["sm"], sticky="ew")
        self.browse_adb_btn = ActionButton(
            toolbar,
            text="Browse adb",
            command=self.browse_adb,
            kind="small",
            width=96,
        )
        self.browse_adb_btn.grid(row=0, column=3, padx=(0, SPACING["md"]), pady=SPACING["sm"])

        # root.py error bar (hidden unless missing)
        self.root_error_frame = ctk.CTkFrame(
            root,
            fg_color=COLORS["red_bg"],
            corner_radius=14,
            border_width=1,
            border_color=COLORS["red"],
        )
        self.root_error_label = ctk.CTkLabel(
            self.root_error_frame,
            text="No se encontró root.py.",
            font=theme.font(12, "bold"),
            text_color=COLORS["red"],
            anchor="w",
        )
        self.root_error_label.pack(side="left", padx=SPACING["md"], pady=SPACING["sm"], fill="x", expand=True)
        ActionButton(
            self.root_error_frame,
            text="Browse root.py",
            command=self.browse_root_py,
            kind="small",
            width=120,
        ).pack(side="right", padx=SPACING["md"], pady=SPACING["sm"])
        self.root_error_frame.grid(row=2, column=0, sticky="ew", pady=(0, SPACING["sm"]))
        self.root_error_frame.grid_remove()

        # Status card
        self.status_card = StatusCard(root, on_refresh=self.on_refresh)
        self.status_card.grid(row=3, column=0, sticky="ew", pady=(0, SPACING["sm"]))
        self.status_card.set_fields(serial=hide_serial(self.serial_target, self.show_serial), fingerprint="—", patch="—", selinux="—")

        # Actions
        actions = ctk.CTkFrame(root, fg_color="transparent")
        actions.grid(row=4, column=0, sticky="ew", pady=(0, SPACING["sm"]))
        actions.grid_columnconfigure(0, weight=1)
        self.btn_run = ActionButton(actions, text="▶ EJECUTAR ROOT", command=self.on_run, kind="primary")
        self.btn_run.grid(row=0, column=0, sticky="ew", padx=(0, SPACING["sm"]))
        self.btn_doctor = ActionButton(actions, text="Doctor", command=self.on_doctor, kind="tonal", width=108)
        self.btn_doctor.grid(row=0, column=1, padx=(0, SPACING["sm"]))
        self.btn_cleanup = ActionButton(actions, text="Cleanup", command=self.on_cleanup, kind="tonal", width=108)
        self.btn_cleanup.grid(row=0, column=2)
        self.btn_uninstall = ActionButton(actions, text="Uninstall everything", command=self.on_uninstall, kind="danger", width=170)
        self.btn_uninstall.grid(row=1, column=0, columnspan=3, sticky="e", pady=(2, 0))

        # Progress
        self.progress = ProgressBar(root)
        self.progress.grid(row=5, column=0, sticky="ew", pady=(SPACING["xs"], SPACING["sm"]))

        # Log view
        self.log_view = LogView(root)
        self.log_view.grid(row=7, column=0, sticky="nsew", pady=(SPACING["xs"], SPACING["sm"]))

        # Footer
        footer = ctk.CTkFrame(root, fg_color="transparent")
        footer.grid(row=8, column=0, sticky="ew")
        footer.grid_columnconfigure(1, weight=1)
        ctk.CTkLabel(
            footer,
            text="uhidroot v%s · Sesión 18 · GPL-2.0" % theme.APP_VERSION,
            font=theme.font(10),
            text_color=COLORS["dim"],
        ).grid(row=0, column=0, sticky="w")
        self.repo_btn = ActionButton(
            footer,
            text="github.com/Cast131/uhidroot",
            command=self.open_repo,
            kind="text",
            width=210,
            font=theme.font(10),
        )
        self.repo_btn.grid(row=0, column=1, padx=SPACING["sm"], sticky="w")
        self.btn_about = ActionButton(footer, text="About", command=self.on_about, kind="small", width=82)
        self.btn_about.grid(row=0, column=2, sticky="e")

    def open_repo(self):
        try:
            webbrowser.open(theme.REPO_URL)
        except Exception:
            pass

    def _initial_refresh(self):
        if self._closing:
            return
        if not self.root_py:
            self.root_error_frame.grid()
            self.status_card.set_state("error", "root.py no encontrado", "Selecciona el archivo con Browse root.py.")
            self._update_buttons()
            return
        if not self._resolve_adb_path():
            return
        self.refresh_status(silent=False)

    def _resolve_adb_path(self):
        mode = self.adb_mode_var.get()
        try:
            p = resolve_adb(mode, self.manual_adb)
            self.adb_path = p
            label = {
                "Auto": "auto (%s)" % p.name,
                "Sistema": "sistema (%s)" % p.name,
                "Del bundle": "del bundle (%s)" % p.name,
                "Manual": "manual (%s)" % p.name,
            }.get(mode, p.name)
            self.adb_status_label.configure(text="ADB: %s" % label, text_color=COLORS["muted"])
            self._update_buttons()
            return True
        except RunnerError as exc:
            self.adb_path = None
            self.adb_status_label.configure(text="ADB: no encontrado", text_color=COLORS["red"])
            self.status_card.set_state(
                "error",
                "ADB no encontrado",
                "Usa «Del bundle» o Browse adb. " + str(exc),
            )
            self._update_buttons()
            return False

    def _on_adb_mode_change(self, value):
        if self._closing:
            return
        if value == "Manual" and not self.manual_adb:
            self.browse_adb()
            return
        if self._resolve_adb_path() and not self.busy:
            self.refresh_status(silent=False)

    def browse_adb(self):
        path = filedialog.askopenfilename(title="Seleccionar binario adb")
        if not path:
            if self.adb_mode_var.get() == "Manual" and not self.manual_adb:
                self.adb_mode_var.set("Auto")
                self._resolve_adb_path()
            return
        self.manual_adb = path
        self.adb_mode_var.set("Manual")
        if self._resolve_adb_path() and not self.busy:
            self.refresh_status(silent=False)

    def browse_root_py(self):
        path = filedialog.askopenfilename(
            title="Seleccionar pc-root-tool/root.py",
            filetypes=[("Python script", "*.py"), ("Todos", "*.*")],
        )
        if not path:
            return
        self.root_py = Path(path)
        if not self.root_py.is_file():
            return
        self.root_error_frame.grid_remove()
        if not self._resolve_adb_path():
            return
        self.refresh_status(silent=False)

    def _update_buttons(self):
        ready = bool(self.root_py and self.root_py.is_file() and self.adb_path and not self.busy)
        state = "normal" if ready else "disabled"
        for b in (self.btn_run, self.btn_doctor, self.btn_cleanup, self.btn_uninstall):
            b.configure(state=state)
        self.status_card.set_refresh_enabled(ready)
        self.adb_seg.configure(state="disabled" if self.busy else "normal")
        self.browse_adb_btn.configure(state="disabled" if self.busy else "normal")

    def _set_busy(self, busy):
        self.busy = busy
        self._update_buttons()

    # ------------------------------------------------------------ operations
    def _new_queue(self):
        q = queue.Queue()
        self.active_queue = q
        return q

    def _stop_active(self):
        runner = self.active_runner
        if runner is not None:
            try:
                runner.stop()
            except Exception:
                pass

    def refresh_status(self, silent=False):
        if self.busy or self._closing:
            return
        self._start_doctor(show_log=False)

    def _start_doctor(self, show_log=False, pending_action=None):
        if self.busy or self._closing:
            return
        if not self.root_py or not self.root_py.is_file():
            self.status_card.set_state("error", "root.py no encontrado", "Usa Browse root.py.")
            return
        if not self.adb_path:
            self._resolve_adb_path()
            if not self.adb_path:
                return
        self.pending_action = pending_action
        self.doctor_show_log = show_log
        q = self._new_queue()
        self.active_kind = "doctor"
        self.current_op_lines = []
        self._set_busy(True)
        self.progress.reset()
        self.progress.set_message("Diagnóstico (Doctor)…")
        if show_log:
            self.log_view.clear()
            self.log_view.append_line("[*] Ejecutando doctor…", "step")
        try:
            runner = RootRunner(
                serial=self.serial_override,
                adb_path=str(self.adb_path),
                mode="doctor",
                root_py=self.root_py,
                event_queue=q,
                show_serial=self.show_serial,
            )
            self.active_runner = runner
            runner.start()
        except Exception as exc:
            self._set_busy(False)
            self.active_runner = None
            self.active_kind = None
            self.active_queue = None
            self.status_card.set_state("error", "Error iniciando Doctor", str(exc))

    def on_refresh(self):
        if self.busy or self._closing:
            return
        if not self.root_py or not self.root_py.is_file():
            self.root_error_frame.grid()
            self.status_card.set_state("error", "root.py no encontrado", "Usa Browse root.py.")
            return
        if not self._resolve_adb_path():
            return
        self._start_doctor(show_log=False)

    def on_doctor(self):
        if self.busy or self._closing:
            return
        if not self.root_py or not self.root_py.is_file():
            self.root_error_frame.grid()
            self.status_card.set_state("error", "root.py no encontrado", "Usa Browse root.py.")
            return
        if not self._resolve_adb_path():
            return
        self._start_doctor(show_log=True)

    def _need_serial(self, action):
        serial = self.serial_override or self.detected_serial
        if serial:
            return serial
        self._start_doctor(show_log=False, pending_action=action)
        return None

    def on_run(self):
        if self.busy or self._closing:
            return
        if not self.root_py or not self.root_py.is_file():
            self.root_error_frame.grid()
            return
        if not self._resolve_adb_path():
            return
        serial = self._need_serial("run")
        if not serial:
            return
        info = self.device_info
        serial_disp = hide_serial(serial, self.show_serial)
        fp = info.get("fingerprint") or "—"
        patch = info.get("patch") or "—"
        sel = info.get("selinux") or "—"
        msg = (
            "Se ejecutará la cadena completa de root sobre:\n\n"
            "Dispositivo: SM-G990U3 (G990U3UESOIZK2)\n"
            "Serial: %s\n"
            "Fingerprint: %s\n"
            "Parche: %s\n"
            "SELinux: %s\n\n"
            "root.py comprobará el estado limpio antes de escribir."
        ) % (serial_disp, fp, patch, sel)
        warning = None
        if sel != "Enforcing" or (info.get("modules") or "").find("mod_kdp_root") >= 0:
            warning = "El dispositivo no parece estar limpio (¿ya rooteado?). root.py se detendrá salvo que uses Cleanup + reinicio."
        if not ConfirmDialog.ask(self, "Ejecutar root", msg, confirm_text="Ejecutar", warning=warning):
            return
        self._start_root_run("run")

    def _start_root_run(self, mode):
        if self.busy or self._closing:
            return
        serial = self.serial_override or self.detected_serial
        if not serial:
            return
        q = self._new_queue()
        self.active_kind = mode
        self.current_op_lines = []
        self._set_busy(True)
        self.progress.reset()
        self.progress.set_message("Iniciando %s…" % ("root" if mode == "run" else mode))
        if mode == "run":
            self.status_card.set_state("loading", "Ejecutando root…", "root.py en curso; progreso y log en tiempo real.")
        elif mode == "cleanup":
            self.status_card.set_state("loading", "Cleanup en curso…", "Deteniendo daemon/mounts y borrando payloads.")
        self.log_view.clear()
        self.log_view.append_line("[*] Ejecutando root.py %s …" % mode, "step")
        try:
            runner = RootRunner(
                serial=serial,
                adb_path=str(self.adb_path),
                mode=mode,
                root_py=self.root_py,
                event_queue=q,
                show_serial=self.show_serial,
            )
            self.active_runner = runner
            runner.start()
        except Exception as exc:
            self._set_busy(False)
            self.active_runner = None
            self.active_kind = None
            self.active_queue = None
            self.log_view.append_line("FAIL: %s" % exc, "fail")
            self.status_card.set_state("error", "Error iniciando root.py", str(exc))

    def on_cleanup(self):
        if self.busy or self._closing:
            return
        if not self.root_py or not self.root_py.is_file():
            self.root_error_frame.grid()
            return
        if not self._resolve_adb_path():
            return
        serial = self._need_serial("cleanup")
        if not serial:
            return
        msg = (
            "Se ejecutará root.py cleanup:\n\n"
            "• detiene el daemon su y desmonta los bind mounts\n"
            "• borra la copia sombra y los payloads de /data/local/tmp\n"
            "• NO desinstala BootRoot ni Shizuku-Next\n\n"
            "Después reinicia el dispositivo para limpiar el módulo y SELinux Permissive."
        )
        if not ConfirmDialog.ask(self, "Cleanup", msg, confirm_text="Cleanup", warning="Operación sobre el dispositivo actual."):
            return
        self._start_root_run("cleanup")

    def on_uninstall(self):
        if self.busy or self._closing:
            return
        if not self.root_py or not self.root_py.is_file():
            self.root_error_frame.grid()
            return
        if not self._resolve_adb_path():
            return
        serial = self._need_serial("uninstall")
        if not serial:
            return
        script = asset_path("uninstall_all.sh")
        if not script.is_file():
            self.status_card.set_state("error", "uninstall_all.sh no encontrado", "Falta assets/uninstall_all.sh en el bundle.")
            return
        msg = (
            "Esto ejecutará uninstall_all.sh y desinstalará TODO:\n\n"
            "• BootRoot (dev.local.bootroot)\n"
            "• Shizuku-Next y sus grants\n"
            "• módulo/copia sombra/su y payloads\n"
            "• accesibilidad/configuración de wireless debugging\n\n"
            "El dispositivo se reiniciará al terminar. No se puede deshacer."
        )
        if not ConfirmDialog.ask(
            self,
            "Uninstall everything",
            msg,
            confirm_text="Continuar",
            danger=True,
            warning="Advertencia: desinstala BootRoot y Shizuku-Next y elimina el auto-root.",
        ):
            return
        if not ConfirmDialog.ask(
            self,
            "Segunda confirmación",
            "¿Seguro que quieres desinstalar todo y reiniciar el dispositivo?",
            confirm_text="Sí, desinstalar todo",
            danger=True,
            warning="Esta es la segunda confirmación. La acción es destructiva.",
        ):
            return
        q = self._new_queue()
        self.active_kind = "uninstall"
        self.current_op_lines = []
        self._set_busy(True)
        self.progress.reset()
        self.progress.set_message("Uninstall everything…")
        self.log_view.clear()
        self.log_view.append_line("[*] Uninstall everything — adb", "step")
        try:
            runner = UninstallRunner(
                serial=serial,
                adb_path=str(self.adb_path),
                script_path=script,
                event_queue=q,
                show_serial=self.show_serial,
            )
            self.active_runner = runner
            runner.start()
        except Exception as exc:
            self._set_busy(False)
            self.active_runner = None
            self.active_kind = None
            self.active_queue = None
            self.log_view.append_line("FAIL: %s" % exc, "fail")

    def on_about(self):
        AboutDialog.show(self, asset_path("about_banner.png"))

    # ------------------------------------------------------------- events
    def _poll_events(self):
        if self._closing:
            return
        q = self.active_queue
        if q is not None:
            try:
                while True:
                    event = q.get_nowait()
                    self._handle_event(event)
            except queue.Empty:
                pass
        if not self._closing:
            self.after(50, self._poll_events)

    def _clean_line(self, line):
        serial = self.serial_override or self.detected_serial
        out = redact_text(line, serial, self.show_serial)
        if not self.show_serial:
            out = re.sub(r"(== device \()([^)]+)(\) ==)", r"\1<serial>\3", out)
        return out

    def _handle_event(self, event):
        etype = event.get("type")
        if etype == "log_line":
            raw_line = event.get("line", "")
            kind = self.active_kind
            if kind == "doctor":
                self.current_op_lines.append(raw_line)
                if self.doctor_show_log:
                    self.log_view.append_line(self._clean_line(raw_line))
            elif kind in ("run", "cleanup", "uninstall"):
                self.log_view.append_line(self._clean_line(raw_line))
        elif etype == "step_start":
            self.progress.step_start(event.get("step", 0), event.get("title", ""))
        elif etype == "step_ok":
            self.progress.step_ok(event.get("step", 0), event.get("status", "OK"))
        elif etype == "step_fail":
            self.progress.step_fail(event.get("step", 0))
        elif etype == "done":
            self._on_done(event)

    def _parse_doctor(self, lines):
        sections = {}
        current = None
        for raw in lines:
            s = raw.strip()
            if not s:
                continue
            m = re.match(r"^== (.+) ==$", s)
            if m:
                current = m.group(1)
                sections[current] = []
                continue
            if current is not None:
                sections[current].append(s)
        serial = None
        for key in sections:
            dm = re.match(r"^device \((.+)\)$", key)
            if dm:
                serial = dm.group(1)
                break
        def clean_values(lines):
            vals = []
            for raw in lines or []:
                sline = raw.strip()
                if not sline:
                    continue
                if sline.startswith("$ ") or sline.startswith("rc=") or sline.startswith("stderr:"):
                    continue
                if sline.startswith("stdout:"):
                    val = sline[len("stdout:"):].strip()
                    if val:
                        vals.append(val)
                    continue
                vals.append(sline)
            return vals

        fp = (clean_values(sections.get("fingerprint")) or ["—"])[0]
        patch = (clean_values(sections.get("security_patch")) or ["—"])[0]
        selinux = (clean_values(sections.get("selinux")) or ["—"])[0]
        modules = "\n".join(clean_values(sections.get("modules")))
        sys_su = "\n".join(clean_values(sections.get("/system/bin/su")))
        su_pid = "\n".join(clean_values(sections.get("su pidfile")))
        su_sock = "\n".join(clean_values(sections.get("su socket")))
        return {
            "serial": serial,
            "fingerprint": fp,
            "patch": patch,
            "selinux": selinux,
            "modules": modules,
            "sysbin_su": sys_su,
            "su_pid": su_pid,
            "su_sock": su_sock,
        }

    def _doctor_error_message(self, lines):
        for line in reversed(lines):
            s = line.strip()
            if s.startswith("FAIL:") or s.startswith("FAIL"):
                return s
        return "No se pudo consultar el dispositivo."

    def _apply_doctor_result(self, exit_code):
        if exit_code != 0:
            msg = self._doctor_error_message(self.current_op_lines)
            if "no device" in msg.lower() or "Conecta" in msg or "device not found" in msg.lower():
                title = "Sin dispositivo"
                detail = "Conecta el teléfono con depuración USB activada."
            elif "adb not found" in msg.lower():
                title = "ADB no encontrado"
                detail = "Usa «Del bundle» o Browse adb."
            else:
                title = "Error de diagnóstico"
                detail = msg
            self.status_card.set_state("error", title, detail)
            self.status_card.set_fields(serial=hide_serial(self.serial_override, self.show_serial), fingerprint="—", patch="—", selinux="—")
            self.device_info.update({"serial": None, "fingerprint": "—", "patch": "—", "selinux": "—", "modules": "", "sysbin_su": ""})
            self.progress.set_message("Diagnóstico falló")
            if self.doctor_show_log:
                self.log_view.append_line("FAIL: " + msg, "fail")
            return False

        info = self._parse_doctor(self.current_op_lines)
        if not info["fingerprint"] and not info["selinux"]:
            self.status_card.set_state("error", "Sin respuesta del dispositivo", "Pulsa Doctor para diagnosticar.")
            return False
        serial = info["serial"] or self.serial_override or self.detected_serial
        self.detected_serial = serial
        self.serial_target = serial
        self.device_info = info
        self.device_info["serial"] = serial
        serial_disp = hide_serial(serial, self.show_serial)
        sel = info["selinux"] or "—"
        modules = info["modules"]
        sys_su = info["sysbin_su"]
        has_mod = "mod_kdp_root" in modules
        has_sys_su = ("/system/bin/su" in sys_su and "No such file" not in sys_su) or (
            "absent" not in sys_su.lower() and "No such file" not in sys_su and bool(sys_su.strip())
        )
        rooted = sel == "Permissive" or has_mod or has_sys_su
        if rooted:
            bits = []
            if has_mod:
                bits.append("mod_kdp_root cargado")
            if has_sys_su:
                bits.append("/system/bin/su presente")
            if sel == "Permissive":
                bits.append("SELinux Permissive")
            self.status_card.set_state(
                "rooted",
                "Root activo" if sel == "Permissive" else "Root detectado",
                " · ".join(bits) if bits else "Estado rooteado",
            )
        elif sel == "Enforcing":
            self.status_card.set_state(
                "clean",
                "Limpio — listo para root",
                "SELinux Enforcing, sin mod_kdp_root ni /system/bin/su activos.",
            )
        else:
            self.status_card.set_state("error", "Estado desconocido", "SELinux: %s" % sel)
        self.status_card.set_fields(
            serial=serial_disp,
            fingerprint=info["fingerprint"] or "—",
            patch=info["patch"] or "—",
            selinux=sel,
        )
        if self.doctor_show_log:
            self.progress.set_message("Doctor completado")
        else:
            self.progress.reset()
            self.progress.set_message("Paso 0/7 — En espera")
        return True

    def _on_done(self, event):
        rc = event.get("exit_code", 1)
        stopped = event.get("stopped", False)
        kind = self.active_kind
        if kind == "doctor":
            ok = self._apply_doctor_result(rc)
            if stopped:
                self.progress.set_message("Diagnóstico cancelado")
            pending = self.pending_action
            self.pending_action = None
            self._finish_operation()
            if ok and pending and not stopped:
                self.after(80, getattr(self, "on_" + pending))
            return

        if stopped:
            self.log_view.append_line("[*] Operación cancelada (proceso hijo terminado).", "warn")
            self.progress.set_message("Cancelado")
            self.status_card.set_state("error", "Operación cancelada", "Usa Doctor para revisar el estado del dispositivo.")
            self._finish_operation()
            return

        if kind == "run":
            if rc == 0:
                self.progress.finish(True)
                self.log_view.append_line("[*] ROOT OK — root activo en el dispositivo.", "ok")
                self.status_card.set_fields(selinux="Permissive")
                self.status_card.set_state("rooted", "Root activo (Permisivo)", "uid=0 confirmado por su -c id y Root Checker.")
                self._finish_operation()
                self.after(500, self._silent_refresh)
            else:
                self.progress.finish(False)
                self.log_view.append_line("FAIL: root.py terminó con exit code %d. Usa Doctor para diagnosticar." % rc, "fail")
                self.status_card.set_state("error", "Fallo al ejecutar root", "Exit code %d — revisa el log y pulsa Doctor." % rc)
                self._finish_operation()
            return

        if kind == "cleanup":
            if rc == 0:
                self.log_view.append_line("[*] Cleanup completado. Reinicia el dispositivo para limpiar módulo/credenciales/Permissive.", "ok")
                self.progress.set_message("Cleanup completado — reinicia el dispositivo")
                self.status_card.set_state("clean", "Cleanup completado", "Reinicia el dispositivo para volver a Enforcing limpio.")
            else:
                self.log_view.append_line("FAIL: cleanup terminó con exit code %d." % rc, "fail")
                self.status_card.set_state("error", "Cleanup con errores", "Exit code %d — revisa el log." % rc)
            self._finish_operation()
            if rc == 0:
                self.after(500, self._silent_refresh)
            return

        if kind == "uninstall":
            if rc == 0:
                self.log_view.append_line("[*] Uninstall completado. El dispositivo se está reiniciando.", "ok")
                self.status_card.set_state("loading", "Reiniciando dispositivo…", "Uninstall everything completado; espera a que vuelva.")
                self.status_card.set_fields(serial="—", fingerprint="—", patch="—", selinux="—")
                self.detected_serial = None
                self.device_info = {"serial": None, "fingerprint": "—", "patch": "—", "selinux": "—", "modules": "", "sysbin_su": ""}
                self.progress.set_message("Uninstall completado — dispositivo reiniciando")
            else:
                self.log_view.append_line("FAIL: uninstall terminó con exit code %d." % rc, "fail")
                self.status_card.set_state("error", "Uninstall con errores", "Exit code %d — revisa el log." % rc)
            self._finish_operation()
            return

        self._finish_operation()

    def _silent_refresh(self):
        if self.busy or self._closing:
            return
        if self.root_py and self.adb_path:
            self._start_doctor(show_log=False)

    def _finish_operation(self):
        self.active_runner = None
        self.active_queue = None
        self.active_kind = None
        self._set_busy(False)

    # --------------------------------------------------------------- close
    def on_close(self):
        if self._closing:
            return
        self._closing = True
        self._stop_active()
        try:
            self.destroy()
        except tk.TclError:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(description="uhidroot SM-G990U3 Root Tool GUI")
    parser.add_argument("--serial", help="serial ADB (opcional; si no se pasa se autodetecta)")
    parser.add_argument("--adb-path", help="ruta a adb (opcional)")
    parser.add_argument("--show-serial", action="store_true", help="mostrar el serial sin redactar")
    args = parser.parse_args(argv)
    app = RootToolApp(serial=args.serial, adb_path=args.adb_path, show_serial=args.show_serial)

    def _term(_signum, _frame):
        if not app._closing:
            try:
                app.after(0, app.on_close)
            except Exception:
                app.on_close()

    try:
        signal.signal(signal.SIGTERM, _term)
    except Exception:
        pass
    try:
        signal.signal(signal.SIGINT, _term)
    except Exception:
        pass

    try:
        app.mainloop()
    except KeyboardInterrupt:
        app.on_close()
    finally:
        if not app._closing:
            app.on_close()
    return 0


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--root-cli":
        try:
            run_root_cli()
            sys.exit(0)
        except SystemExit as exc:
            sys.exit(exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1))
    sys.exit(main())
