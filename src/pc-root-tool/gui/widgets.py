# SPDX-License-Identifier: GPL-2.0-only
"""Reusable CustomTkinter widgets for the uhidroot desktop UI."""

import datetime
import tkinter as tk
from tkinter import filedialog
from pathlib import Path

import customtkinter as ctk
from PIL import Image

import theme
from theme import COLORS, SPACING, RADIUS


def _preset(kind):
    if kind == "primary":
        return {
            "fg_color": COLORS["green"],
            "hover_color": COLORS["green_hover"],
            "text_color": COLORS["green_text"],
            "corner_radius": 22,
            "height": 54,
            "font": theme.font(17, "bold"),
        }
    if kind == "tonal":
        return {
            "fg_color": COLORS["surface2"],
            "hover_color": COLORS["surface3"],
            "text_color": COLORS["text"],
            "border_width": 1,
            "border_color": COLORS["border"],
            "corner_radius": 18,
            "height": 42,
            "font": theme.font(13, "bold"),
        }
    if kind == "small":
        return {
            "fg_color": COLORS["surface2"],
            "hover_color": COLORS["surface3"],
            "text_color": COLORS["text"],
            "border_width": 1,
            "border_color": COLORS["border"],
            "corner_radius": 14,
            "height": 30,
            "font": theme.font(11, "bold"),
        }
    if kind == "text":
        return {
            "fg_color": "transparent",
            "hover_color": COLORS["surface2"],
            "text_color": COLORS["text"],
            "corner_radius": 14,
            "height": 32,
            "font": theme.font(12),
        }
    if kind == "danger":
        return {
            "fg_color": "transparent",
            "hover_color": COLORS["red_bg"],
            "text_color": COLORS["red"],
            "corner_radius": 14,
            "height": 34,
            "font": theme.font(12, "bold"),
        }
    return {}


class ActionButton(ctk.CTkButton):
    def __init__(self, master, text, command=None, kind="tonal", **kwargs):
        opts = _preset(kind)
        opts.update(kwargs)
        super().__init__(master, text=text, command=command, **opts)


class StatusCard(ctk.CTkFrame):
    def __init__(self, master, on_refresh=None):
        super().__init__(
            master,
            fg_color=COLORS["surface"],
            corner_radius=RADIUS["card"],
            border_width=1,
            border_color=COLORS["border"],
        )
        self.grid_columnconfigure(1, weight=1)
        self.on_refresh = on_refresh

        self.dot = ctk.CTkLabel(
            self,
            text="●",
            font=theme.font(30, "bold"),
            text_color=COLORS["dim"],
            width=42,
        )
        self.dot.grid(row=0, column=0, rowspan=2, padx=(SPACING["lg"], SPACING["sm"]), pady=(SPACING["lg"], 0), sticky="n")

        self.status_label = ctk.CTkLabel(
            self,
            text="Comprobando dispositivo…",
            font=theme.font(20, "bold"),
            text_color=COLORS["text_strong"],
            anchor="w",
        )
        self.status_label.grid(row=0, column=1, padx=(0, SPACING["sm"]), pady=(SPACING["lg"], 0), sticky="ew")

        self.detail_label = ctk.CTkLabel(
            self,
            text="",
            font=theme.font(12),
            text_color=COLORS["muted"],
            anchor="w",
            justify="left",
        )
        self.detail_label.grid(row=1, column=1, padx=(0, SPACING["sm"]), pady=(0, SPACING["sm"]), sticky="ew")

        self.refresh_btn = ActionButton(
            self,
            text="Refrescar",
            command=on_refresh,
            kind="small",
            width=96,
        )
        self.refresh_btn.grid(row=0, column=2, rowspan=2, padx=(SPACING["sm"], SPACING["lg"]), pady=SPACING["lg"], sticky="ne")

        fields = ctk.CTkFrame(self, fg_color="transparent")
        fields.grid(row=2, column=0, columnspan=3, padx=SPACING["lg"], pady=(0, SPACING["lg"]), sticky="ew")
        fields.grid_columnconfigure(1, weight=1)

        self.field_labels = {}
        rows = [
            ("serial", "Serial"),
            ("fingerprint", "Fingerprint"),
            ("patch", "Parche"),
            ("selinux", "SELinux"),
        ]
        for idx, (key, label) in enumerate(rows):
            ctk.CTkLabel(
                fields,
                text=label,
                font=theme.font(11, "bold"),
                text_color=COLORS["dim"],
                width=92,
                anchor="w",
            ).grid(row=idx, column=0, padx=(0, SPACING["sm"]), pady=2, sticky="w")
            val = ctk.CTkLabel(
                fields,
                text="—",
                font=theme.mono_font(11) if key in ("fingerprint", "serial") else theme.font(12),
                text_color=COLORS["text"],
                anchor="w",
                justify="left",
            )
            val.grid(row=idx, column=1, pady=2, sticky="ew")
            self.field_labels[key] = val

    def set_state(self, level, title, detail=""):
        color_map = {
            "clean": COLORS["green_bright"],
            "rooted": COLORS["yellow"],
            "error": COLORS["red"],
            "loading": COLORS["blue"],
        }
        self.dot.configure(text_color=color_map.get(level, COLORS["dim"]))
        self.status_label.configure(text=title)
        self.detail_label.configure(text=detail or "")

    def set_fields(self, serial=None, fingerprint=None, patch=None, selinux=None):
        if serial is not None:
            self.field_labels["serial"].configure(text=serial or "—")
        if fingerprint is not None:
            self.field_labels["fingerprint"].configure(text=fingerprint or "—")
        if patch is not None:
            self.field_labels["patch"].configure(text=patch or "—")
        if selinux is not None:
            self.field_labels["selinux"].configure(text=selinux or "—")

    def set_refresh_enabled(self, enabled):
        self.refresh_btn.configure(state="normal" if enabled else "disabled")


class ProgressBar(ctk.CTkFrame):
    TOTAL = 7

    def __init__(self, master):
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)
        self.step_label = ctk.CTkLabel(
            self,
            text="Paso 0/7 — En espera",
            font=theme.font(12, "bold"),
            text_color=COLORS["text"],
            anchor="w",
        )
        self.step_label.grid(row=0, column=0, sticky="w")
        self.percent_label = ctk.CTkLabel(
            self,
            text="0%",
            font=theme.mono_font(12, "bold"),
            text_color=COLORS["muted"],
            anchor="e",
        )
        self.percent_label.grid(row=0, column=1, sticky="e")

        self.seg_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.seg_frame.grid(row=1, column=0, columnspan=2, pady=(SPACING["xs"], 0), sticky="ew")
        for i in range(self.TOTAL):
            self.seg_frame.grid_columnconfigure(i, weight=1, uniform="seg")
        self.segments = []
        for i in range(self.TOTAL):
            seg = ctk.CTkFrame(
                self.seg_frame,
                height=10,
                corner_radius=5,
                fg_color=COLORS["surface2"],
            )
            seg.grid(row=0, column=i, padx=(0 if i == 0 else 3, 0 if i == self.TOTAL - 1 else 3), sticky="ew")
            self.segments.append(seg)
        self.reset()

    def _refresh_percent(self, done_count):
        pct = int(round(done_count * 100 / self.TOTAL))
        self.percent_label.configure(text="%d%%" % pct)

    def reset(self):
        self.statuses = [None] * self.TOTAL
        self.current = None
        for seg in self.segments:
            seg.configure(fg_color=COLORS["surface2"])
        self.step_label.configure(text="Paso 0/7 — En espera")
        self.percent_label.configure(text="0%")

    def set_message(self, text):
        self.step_label.configure(text=text)

    def step_start(self, step, title):
        if step < 1 or step > self.TOTAL:
            return
        self.current = step
        self.statuses[step - 1] = "active"
        self.segments[step - 1].configure(fg_color=COLORS["blue"])
        short = title[:70]
        self.step_label.configure(text="Paso %d/%d: %s" % (step, self.TOTAL, short))
        done = sum(1 for s in self.statuses if s in ("ok", "warn", "fail"))
        self._refresh_percent(done)

    def step_ok(self, step, status="OK"):
        if step < 1 or step > self.TOTAL:
            return
        self.statuses[step - 1] = "warn" if status in ("WARN", "SKIP") else "ok"
        color = COLORS["yellow"] if status in ("WARN", "SKIP") else COLORS["green"]
        self.segments[step - 1].configure(fg_color=color)
        done = sum(1 for s in self.statuses if s in ("ok", "warn", "fail"))
        self._refresh_percent(done)
        if self.current == step:
            self.step_label.configure(text="Paso %d/%d completado" % (step, self.TOTAL))

    def step_fail(self, step):
        if step < 1 or step > self.TOTAL:
            return
        self.statuses[step - 1] = "fail"
        self.segments[step - 1].configure(fg_color=COLORS["red"])
        done = sum(1 for s in self.statuses if s in ("ok", "warn", "fail"))
        self._refresh_percent(done)
        self.step_label.configure(text="Paso %d/%d: FAIL" % (step, self.TOTAL))

    def finish(self, success):
        if success:
            for i, seg in enumerate(self.segments):
                if self.statuses[i] not in ("warn", "fail"):
                    seg.configure(fg_color=COLORS["green"])
            self.step_label.configure(text="Completado — Root OK")
            self.percent_label.configure(text="100%")
        else:
            self.step_label.configure(text="Operación finalizada con error")


class LogView(ctk.CTkFrame):
    def __init__(self, master):
        super().__init__(
            master,
            fg_color=COLORS["surface"],
            corner_radius=RADIUS["card"],
            border_width=1,
            border_color=COLORS["border"],
        )
        self.grid_rowconfigure(1, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.auto_scroll = True
        self.running = False

        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=SPACING["lg"], pady=(SPACING["md"], SPACING["sm"]))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(
            header,
            text="REGISTRO",
            font=theme.font(11, "bold"),
            text_color=COLORS["dim"],
            anchor="w",
        ).grid(row=0, column=0, sticky="w")
        self.save_btn = ActionButton(header, text="Save Log", command=self.save_log, kind="small", width=88)
        self.save_btn.grid(row=0, column=1, padx=(SPACING["sm"], 0))
        self.copy_btn = ActionButton(header, text="Copy Log", command=self.copy_log, kind="small", width=88)
        self.copy_btn.grid(row=0, column=2, padx=(SPACING["sm"], 0))

        body = ctk.CTkFrame(self, fg_color=COLORS["log_bg"], corner_radius=14)
        body.grid(row=1, column=0, sticky="nsew", padx=SPACING["md"], pady=(0, SPACING["md"]))
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)

        self.text = tk.Text(
            body,
            bg=COLORS["log_bg"],
            fg=COLORS["log_text"],
            insertbackground=COLORS["text"],
            selectbackground=COLORS["surface4"],
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            wrap="word",
            font=theme.mono_font(11),
            padx=10,
            pady=8,
            state="disabled",
            undo=False,
        )
        self.text.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=6)
        self.scroll = ctk.CTkScrollbar(body, command=self.text.yview)
        self.scroll.grid(row=0, column=1, sticky="ns", padx=(0, 6), pady=6)
        self.text.configure(yscrollcommand=self.scroll.set)

        self.text.tag_config("default", foreground=COLORS["log_text"])
        self.text.tag_config("ok", foreground=COLORS["green_bright"])
        self.text.tag_config("fail", foreground=COLORS["red"])
        self.text.tag_config("info", foreground=COLORS["blue"])
        self.text.tag_config("step", foreground=COLORS["muted"])
        self.text.tag_config("warn", foreground=COLORS["yellow"])
        self.text.tag_config("dim", foreground=COLORS["dim"])
        self.text.tag_config("title", foreground=COLORS["text_strong"])
        self._append_placeholder()

    def _append_placeholder(self):
        self._insert("Listo. Pulsa «Refrescar» o «Doctor» para diagnosticar el dispositivo.\n", "dim")

    def _insert(self, text, tag):
        self.text.configure(state="normal")
        self.text.insert("end", text, tag)
        self.text.configure(state="disabled")
        if self.auto_scroll:
            self.text.see("end")

    @staticmethod
    def classify(line):
        s = line.strip()
        if any(x in s for x in ("FAIL", "[-]", "Traceback", "ERROR", "No such file")):
            return "fail"
        if s.startswith("[+]"):
            return "info"
        if s.startswith("[*]"):
            return "step"
        if s.startswith("==") or s.startswith("---"):
            return "title"
        if s.startswith("$ "):
            return "dim"
        if any(x in s for x in ("OK:", " ROOT OK", "ROOT OK", "PASS", "uid=0", "su_setup_ok=1", "su_ready=1")):
            return "ok"
        if any(x in s for x in ("WARN", "SKIP", "WARNING")):
            return "warn"
        return "default"

    def clear(self):
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")

    def append_line(self, line, force_tag=None):
        tag = force_tag or self.classify(line)
        self._insert(line + "\n", tag)

    def get_text(self):
        return self.text.get("1.0", "end-1c")

    def copy_log(self):
        txt = self.get_text()
        try:
            self.clipboard_clear()
            self.clipboard_append(txt)
            self._flash_button(self.copy_btn)
        except tk.TclError:
            pass

    def save_log(self):
        default = "uhidroot_log_%s.txt" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = filedialog.asksaveasfilename(
            title="Guardar log",
            defaultextension=".txt",
            initialfile=default,
            filetypes=[("Texto", "*.txt"), ("Todos", "*.*")],
        )
        if not path:
            return
        try:
            Path(path).write_text(self.get_text() + "\n", encoding="utf-8")
            self._flash_button(self.save_btn)
        except OSError as exc:
            self._insert("No se pudo guardar el log: %s\n" % exc, "fail")

    def _flash_button(self, button):
        try:
            old = button.cget("text")
            button.configure(text="✓")
            button.after(1200, lambda: button.configure(text=old))
        except Exception:
            pass


class ConfirmDialog(ctk.CTkToplevel):
    def __init__(self, parent, title, message, confirm_text="Confirmar", cancel_text="Cancelar", danger=False, warning=None):
        super().__init__(parent, fg_color=COLORS["surface"])
        self.title(title)
        self.resizable(False, False)
        self.result = False
        self._parent = parent
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._cancel)
        self.bind("<Escape>", lambda _e: self._cancel())

        width = 520
        self.geometry("%dx%d" % (width, 270 if warning else 220))
        self.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self,
            text=title,
            font=theme.font(18, "bold"),
            text_color=COLORS["text_strong"],
            anchor="w",
        ).grid(row=0, column=0, sticky="ew", padx=SPACING["xl"], pady=(SPACING["xl"], SPACING["sm"]))

        msg = ctk.CTkLabel(
            self,
            text=message,
            font=theme.font(13),
            text_color=COLORS["text"],
            anchor="w",
            justify="left",
            wraplength=width - 48,
        )
        msg.grid(row=1, column=0, sticky="ew", padx=SPACING["xl"], pady=(0, SPACING["sm"]))

        row = 2
        if warning:
            wrn = ctk.CTkLabel(
                self,
                text=warning,
                font=theme.font(12, "bold"),
                text_color=COLORS["red"] if danger else COLORS["yellow"],
                anchor="w",
                justify="left",
                wraplength=width - 48,
            )
            wrn.grid(row=2, column=0, sticky="ew", padx=SPACING["xl"], pady=(0, SPACING["sm"]))
            row = 3

        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=row, column=0, sticky="e", padx=SPACING["xl"], pady=(SPACING["md"], SPACING["xl"]))
        ActionButton(btns, text=cancel_text, command=self._cancel, kind="tonal", width=110).pack(side="left", padx=(0, SPACING["sm"]))
        ActionButton(
            btns,
            text=confirm_text,
            command=self._confirm,
            kind="tonal",
            width=130,
            fg_color=COLORS["red"] if danger else COLORS["green"],
            hover_color=COLORS["red_hover"] if danger else COLORS["green_hover"],
            text_color="#2B0B0B" if danger else COLORS["green_text"],
        ).pack(side="left")

        self.after(80, self._center_and_focus)

    def _center_and_focus(self):
        try:
            self.update_idletasks()
            px = self._parent.winfo_rootx()
            py = self._parent.winfo_rooty()
            pw = self._parent.winfo_width()
            ph = self._parent.winfo_height()
            w = self.winfo_width()
            h = self.winfo_height()
            x = px + max(0, (pw - w) // 2)
            y = py + max(0, (ph - h) // 2)
            self.geometry("+%d+%d" % (x, y))
            self.lift()
            self.focus_force()
            self.grab_set()
        except tk.TclError:
            pass

    def _confirm(self):
        self.result = True
        self.grab_release()
        self.destroy()

    def _cancel(self):
        self.result = False
        try:
            self.grab_release()
        except tk.TclError:
            pass
        self.destroy()

    @classmethod
    def ask(cls, parent, title, message, confirm_text="Confirmar", danger=False, warning=None):
        dlg = cls(parent, title, message, confirm_text=confirm_text, danger=danger, warning=warning)
        parent.wait_window(dlg)
        return dlg.result


ABOUT_TEXT = """uhidroot — SM-G990U3 Root Tool
Versión {version} · Sesión 18

REPOSITORIO
https://github.com/Cast131/uhidroot

QUÉ HACE
Automatiza la cadena de root para Samsung SM-G990U3 con Android 16 /
One UI 8, kernel 5.4.289-qgki, build G990U3UESOIZK2 y parche 2026-11-05:
leak KASLR (CVE-2026-98499), escritura UAF sobre selinux_enforcing
(CVE-2026-99491), credencial capability-only, módulo KDP mínimo, daemon
`su` en memoria, bind mounts con contextos SELinux preservados y
verificación con `su -c id` y Root Checker. La UI no reescribe `root.py`:
lo ejecuta como subproceso (en el bundle, en modo CLI interno).

LIMITACIONES Y ADVERTENCIAS
- Root en memoria (efímero) re-aplicado en cada arranque; no es un root
  persistente clásico ni Magisk/KernelSU. El módulo, daemon `su`, socket
  y bind mounts desaparecen al reiniciar.
- Deja SELinux en Permissive. El dominio de la credencial root es
  u:r:kernel:s0; en Enforcing no hay shell root funcional.
- El daemon `su` es mínimo: acepta cualquier cliente local que conecte a
  /data/local/tmp/su.sock (0666), sin allowlist ni UI de permisos; `su`
  interactivo no conserva cd/variables entre líneas.
- Depende de CVE-2026-98499 y CVE-2026-99491 sin parchear y de KDP/DEFEX
  concretos de este build; no funciona en firmware actualizado que
  incluya los fixes. Offsets, vermagic, CRCs, CFI y direcciones KDP son
  específicos de SM-G990U3 / G990U3UESOIZK2 (Linux 5.4.289-qgki).
- La copia sombra de /system/bin (~64 MB) añade ~26–33 s al boot; el
  flujo PC completo midió ~31 s desde un arranque limpio. Requiere
  depuración USB activa y pantalla desbloqueada para Root Checker.
- El reclaim de la UAF es probabilístico; un fallo puede provocar panic
  o dejar el dispositivo en un estado parcial. Usa solo un dispositivo
  propio y bajo tu responsabilidad.
- La verificación automática de Root Checker por UI es best-effort
  (versión/idioma/resolución de la app); el paso 6 de `root.py` ya
  verifica `su -c id` → uid=0.
- `Cleanup` elimina la cadena de PC y requiere reboot para limpiar
  módulo/credenciales/Permissive; no desinstala BootRoot ni Shizuku-Next.
  Además borra los payloads de /data/local/tmp, por lo que el auto-root de
  BootRoot no se ejecutará en el siguiente boot hasta volver a ejecutar
  root.py/la GUI (que los vuelve a empujar). `Uninstall everything`
  ejecuta `uninstall_all.sh`, desinstala BootRoot y Shizuku-Next y
  reinicia el dispositivo.
- No se modifica /system de forma persistente. Bootloader bloqueado y
  Knox 0x0 observados; no se garantiza que sigan así en otros builds o
  tras actualizaciones.

CRÉDITOS
Investigación upstream CVE-2026-98499 / CVE-2026-99491: woshigenm.
Patrones Samsung KDP/RKP/DEFEX: KernelSU, Root-My-Galaxy-Payloads,
S24U-99491-RootTimer, ghostlock-a17. IPC shell y arranque: Shizuku /
Shizuku-Next. Automatización PC y GUI: proyecto uhidroot.

DISCLAIMER
Material de investigación y educación para tu propio dispositivo. Puede
anular garantías, bloquear el dispositivo, borrar datos o reducir su
seguridad. Los autores no se responsabilizan de daños ni del uso
indebido. Cumple las leyes locales y no lo uses en dispositivos ajenos.
Licencia GPL-2.0; componentes upstream MIT/GPL-2.0 conforme a
THIRD_PARTY_NOTICES.md.
""".format(version=theme.APP_VERSION)


class AboutDialog(ctk.CTkToplevel):
    def __init__(self, parent, banner_path=None):
        super().__init__(parent, fg_color=COLORS["surface"])
        self.title("About — uhidroot")
        self.geometry("700x620")
        self.minsize(560, 480)
        self.transient(parent)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.bind("<Escape>", lambda _e: self.destroy())

        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=SPACING["xl"], pady=(SPACING["xl"], SPACING["sm"]))
        top.grid_columnconfigure(1, weight=1)

        if banner_path and Path(banner_path).is_file():
            try:
                img = Image.open(banner_path)
                ctk_img = ctk.CTkImage(light_image=img, dark_image=img, size=(360, 100))
                ctk.CTkLabel(top, text="", image=ctk_img).grid(row=0, column=0, rowspan=2, padx=(0, SPACING["md"]), sticky="w")
                self._banner_ref = ctk_img
            except Exception:
                pass
        ctk.CTkLabel(top, text="uhidroot", font=theme.font(24, "bold"), text_color=COLORS["text_strong"], anchor="w").grid(row=0, column=1, sticky="w")
        ctk.CTkLabel(
            top,
            text="SM-G990U3 Root Tool · v%s" % theme.APP_VERSION,
            font=theme.font(12),
            text_color=COLORS["muted"],
            anchor="w",
        ).grid(row=1, column=1, sticky="w")

        link_btn = ActionButton(top, text="Abrir GitHub", command=self._open_repo, kind="small", width=120)
        link_btn.grid(row=0, column=2, rowspan=2, sticky="ne")

        body = ctk.CTkFrame(self, fg_color=COLORS["log_bg"], corner_radius=14)
        body.grid(row=1, column=0, rowspan=2, sticky="nsew", padx=SPACING["xl"], pady=(0, SPACING["md"]))
        body.grid_rowconfigure(0, weight=1)
        body.grid_columnconfigure(0, weight=1)
        txt = tk.Text(
            body,
            bg=COLORS["log_bg"],
            fg=COLORS["log_text"],
            relief="flat",
            borderwidth=0,
            highlightthickness=0,
            wrap="word",
            font=theme.font(12),
            padx=12,
            pady=10,
            state="normal",
        )
        txt.grid(row=0, column=0, sticky="nsew", padx=(6, 0), pady=6)
        sb = ctk.CTkScrollbar(body, command=txt.yview)
        sb.grid(row=0, column=1, sticky="ns", padx=(0, 6), pady=6)
        txt.configure(yscrollcommand=sb.set)
        txt.insert("1.0", ABOUT_TEXT)
        txt.configure(state="disabled")

        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.grid(row=3, column=0, sticky="e", padx=SPACING["xl"], pady=(0, SPACING["lg"]))
        ActionButton(btns, text="Cerrar", command=self.destroy, kind="tonal", width=100).pack(side="right")

        self.after(80, self._center_and_focus)

    def _open_repo(self):
        import webbrowser
        webbrowser.open(theme.REPO_URL)

    def _center_and_focus(self):
        try:
            self.update_idletasks()
            px = self.master.winfo_rootx()
            py = self.master.winfo_rooty()
            pw = self.master.winfo_width()
            ph = self.master.winfo_height()
            w = self.winfo_width()
            h = self.winfo_height()
            self.geometry("+%d+%d" % (px + max(0, (pw - w) // 2), py + max(0, (ph - h) // 2)))
            self.lift()
            self.focus_force()
        except tk.TclError:
            pass

    @classmethod
    def show(cls, parent, banner_path=None):
        dlg = cls(parent, banner_path)
        parent.wait_window(dlg)
