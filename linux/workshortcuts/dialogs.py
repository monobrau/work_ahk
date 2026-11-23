"""Tkinter dialogs marshalled to a dedicated UI thread.

Use a separate DialogBridge per session so local Wayland prompts open on
Xwayland (:1) while xrdp prompts stay on DISPLAY=:10 — systemd --user often
has both in the environment at once.
"""

from __future__ import annotations

import ctypes
import logging
import os
import queue
import threading

try:
    # Before Tk or python-xlib. XInitThreads is ignored once either has touched Xlib.
    _x11 = ctypes.CDLL("libX11.so.6")
    _x11.XInitThreads.restype = ctypes.c_int
    _x11.XInitThreads()
except OSError:
    pass

import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog
from tkinter.scrolledtext import ScrolledText
from typing import Any, Callable

log = logging.getLogger(__name__)

# Hyprland matches this class and floats the prompt instead of tiling it.
DIALOG_CLASS = "WorkShortcutsDialog"


def return_key_cancels(blank: bool) -> bool:
    """Enter closes a form with nothing in it. A filled form still submits."""
    return blank


def find_local_xwayland() -> tuple[str, str | None] | None:
    """Return (DISPLAY, XAUTHORITY) for local Xwayland, not xrdp."""
    x11 = Path("/tmp/.X11-unix")
    if not x11.is_dir():
        return None
    candidates: list[int] = []
    for sock in x11.iterdir():
        if not sock.name.startswith("X"):
            continue
        num = sock.name[1:]
        if not num.isdigit():
            continue
        n = int(num)
        # xrdp commonly uses :10+; local Xwayland is usually :0/:1.
        if n >= 10:
            continue
        try:
            if sock.stat().st_uid != os.getuid() and n != 0:
                continue
        except OSError:
            continue
        candidates.append(n)
    if not candidates:
        return None
    # Prefer highest below 10 (often :1 when :0 is root-only).
    candidates.sort(reverse=True)
    display = f":{candidates[0]}"
    # Prefer Plasma's runtime cookie; ~/.Xauthority is for xrdp :10 and won't auth :1.
    runtime = Path(os.environ.get("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}"))
    found = sorted(runtime.glob("xauth_*"))
    if found:
        xauth = str(found[0])
    else:
        xauth = os.environ.get("XAUTHORITY")
        if xauth and not Path(xauth).exists():
            xauth = None
    return display, xauth


def dialog_origin(
    width: int,
    height: int,
    monitors: list[tuple[int, int, int, int, bool]],
    pointer: tuple[int, int] | None,
) -> tuple[int, int, int, int]:
    """Place a dialog fully inside the monitor under the pointer, else the primary."""
    mon: tuple[int, int, int, int, bool] | None = None
    if pointer is not None:
        px, py = pointer
        for candidate in monitors:
            ox, oy, sw, sh, _primary = candidate
            if ox <= px < ox + sw and oy <= py < oy + sh:
                mon = candidate
                break
    if mon is None:
        mon = next((candidate for candidate in monitors if candidate[4]), None)
    if mon is None and monitors:
        mon = monitors[0]
    if mon is None:
        return 80, 80, width, height
    ox, oy, sw, sh, _primary = mon
    width = min(width, max(200, sw - 80))
    height = min(height, max(120, sh - 80))
    x = ox + max(0, (sw - width) // 2)
    y = oy + max(0, (sh - height) // 2)
    x = min(x, ox + sw - width)
    y = min(y, oy + sh - height)
    return x, y, width, height


def _xrandr_monitors(display: str | None, xauthority: str | None) -> list[tuple[int, int, int, int, bool]]:
    import subprocess

    env = os.environ.copy()
    if display:
        env["DISPLAY"] = display
    if xauthority:
        env["XAUTHORITY"] = xauthority
    try:
        text = subprocess.check_output(["xrandr", "--query"], text=True, timeout=2, env=env)
    except Exception:
        log.debug("Could not read monitor layout", exc_info=True)
        return []
    found: list[tuple[int, int, int, int, bool]] = []
    for line in text.splitlines():
        if " connected " not in line:
            continue
        primary = " primary " in f" {line} "
        for part in line.split():
            if "x" not in part or "+" not in part:
                continue
            try:
                wh, xs, ys = part.split("+", 2)
                w_text, h_text = wh.split("x", 1)
                found.append((int(xs), int(ys), int(w_text), int(h_text), primary))
            except ValueError:
                continue
            break
    return found


def _pointer_xy(display: str | None, xauthority: str | None) -> tuple[int, int] | None:
    old_display = os.environ.get("DISPLAY")
    old_auth = os.environ.get("XAUTHORITY")
    try:
        if display:
            os.environ["DISPLAY"] = display
        if xauthority:
            os.environ["XAUTHORITY"] = xauthority
        from Xlib import display as Xdisplay

        dpy = Xdisplay.Display()
        try:
            pointer = dpy.screen().root.query_pointer()
            return int(pointer.root_x), int(pointer.root_y)
        finally:
            dpy.close()
    except Exception:
        log.debug("Could not read pointer position", exc_info=True)
        return None
    finally:
        if old_display is None:
            os.environ.pop("DISPLAY", None)
        else:
            os.environ["DISPLAY"] = old_display
        if old_auth is None:
            os.environ.pop("XAUTHORITY", None)
        else:
            os.environ["XAUTHORITY"] = old_auth


def _place_on_active_monitor(win: tk.Toplevel, display: str | None, xauthority: str | None) -> None:
    """Center a dialog on the monitor under the pointer so it is not left off-screen."""
    win.update_idletasks()
    width = max(win.winfo_reqwidth(), 480)
    height = max(win.winfo_reqheight(), 160)
    origin = dialog_origin(
        width,
        height,
        _xrandr_monitors(display, xauthority),
        _pointer_xy(display, xauthority),
    )
    x, y, width, height = origin
    win.geometry(f"{width}x{height}+{x}+{y}")
    try:
        win.attributes("-topmost", True)
    except tk.TclError:
        pass
    win.lift()
    log.info("Dialog %r placed at %sx%s+%s+%s", win.title(), width, height, x, y)


def _new_dialog(root: tk.Misc, title: str) -> tk.Toplevel:
    """A small prompt. The class is what Omarchy uses to float it above other windows."""
    win = tk.Toplevel(root, class_=DIALOG_CLASS)
    win.title(title)
    try:
        win.attributes("-topmost", True)
    except tk.TclError:
        pass
    try:
        win.attributes("-type", "dialog")
    except tk.TclError:
        pass
    return win


def _fields_blank(widgets: list[tk.Entry | tk.Text]) -> bool:
    for widget in widgets:
        if isinstance(widget, tk.Text):
            text = widget.get("1.0", "end")
        else:
            text = widget.get()
        if text.strip():
            return False
    return True


def _wire_dialog_keys(
    win: tk.Toplevel,
    submit: Callable[[], None],
    cancel: Callable[[], None],
    text_widgets: list[tk.Text] | None = None,
    blank: Callable[[], bool] | None = None,
) -> None:
    """Enter submits a filled form and closes an empty one. Escape always cancels.

    In Text widgets, Shift+Enter inserts a newline.
    """

    def on_return(_event: tk.Event | None = None) -> str:
        if blank is not None and return_key_cancels(blank()):
            cancel()
        else:
            submit()
        return "break"

    def on_shift_return(event: tk.Event) -> str:
        widget = event.widget
        if isinstance(widget, tk.Text):
            widget.insert("insert", "\n")
        return "break"

    win.bind("<Return>", on_return)
    win.bind("<KP_Enter>", on_return)
    win.bind("<Escape>", lambda _e: cancel())
    for text in text_widgets or []:
        # Override Text's default newline so bare Enter submits the dialog.
        text.bind("<Return>", on_return)
        text.bind("<KP_Enter>", on_return)
        text.bind("<Shift-Return>", on_shift_return)


class DialogBridge:
    """Run dialogs on a dedicated Tk main thread; call from any worker thread."""

    def __init__(
        self,
        display: str | None = None,
        xauthority: str | None = None,
    ) -> None:
        self.display = display
        self.xauthority = xauthority
        self._req_q: queue.Queue[tuple[Callable[[], Any], queue.Queue[Any]]] = queue.Queue()
        self._thread: threading.Thread | None = None
        self._root: tk.Tk | None = None
        self._started = threading.Event()
        self._start_error: BaseException | None = None
        self._keeper_panel: tk.Toplevel | None = None
        self._keeper_panel_ids: set[int] = set()
        self._keeper_panel_open = False
        self._keeper_panel_geometry: str | None = None
        self._keeper_totp_after: str | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._start_error = None
        self._started.clear()
        self._thread = threading.Thread(target=self._run, name="tk-dialogs", daemon=True)
        self._thread.start()
        if not self._started.wait(timeout=5):
            raise RuntimeError(
                f"Tk dialog thread failed to start (display={self.display!r})"
            )
        if self._start_error is not None:
            raise RuntimeError(
                f"Tk dialogs unavailable on display={self.display!r}: {self._start_error}"
            ) from self._start_error

    def stop(self) -> None:
        if self._root is not None:
            try:
                self._root.after(0, self._root.quit)
            except Exception:
                pass

    def _run(self) -> None:
        # Tk reads DISPLAY/XAUTHORITY at connect time. Save/restore so a Wayland
        # bridge on :1 does not poison the xrdp bridge on :10 (or vice versa).
        old_display = os.environ.get("DISPLAY")
        old_xauth = os.environ.get("XAUTHORITY")
        try:
            if self.display:
                os.environ["DISPLAY"] = self.display
            if self.xauthority:
                os.environ["XAUTHORITY"] = self.xauthority
            elif "XAUTHORITY" in os.environ and self.display:
                # Avoid reusing the other session's cookie.
                os.environ.pop("XAUTHORITY", None)
            self._root = tk.Tk()
            self._root.withdraw()
            log.info(
                "Tk dialogs ready on DISPLAY=%s",
                self.display or os.environ.get("DISPLAY"),
            )
        except BaseException as exc:
            self._start_error = exc
            self._started.set()
            return
        finally:
            if old_display is None:
                os.environ.pop("DISPLAY", None)
            else:
                os.environ["DISPLAY"] = old_display
            if old_xauth is None:
                os.environ.pop("XAUTHORITY", None)
            else:
                os.environ["XAUTHORITY"] = old_xauth

        self._started.set()

        def pump() -> None:
            try:
                while True:
                    fn, resp_q = self._req_q.get_nowait()
                    try:
                        resp_q.put(fn())
                    except Exception as exc:
                        resp_q.put(exc)
            except queue.Empty:
                pass
            if self._root is not None:
                self._root.after(50, pump)

        pump()
        self._root.mainloop()

    def call(self, fn: Callable[[], Any], timeout: float | None = 300) -> Any:
        self.start()
        resp_q: queue.Queue[Any] = queue.Queue()
        self._req_q.put((fn, resp_q))
        result = resp_q.get(timeout=timeout)
        if isinstance(result, Exception):
            raise result
        return result

    def copy_to_clipboard(self, text: str) -> None:
        """Set the Tk/X11 clipboard (works in xrdp sessions where wl-copy does not)."""

        def _do() -> None:
            assert self._root is not None
            self._root.clipboard_clear()
            self._root.clipboard_append(text)
            self._root.update()

        self.call(_do)

    def input_box(self, title: str, prompt: str, initial: str = "") -> str | None:
        def _do() -> str | None:
            assert self._root is not None
            win = _new_dialog(self._root, title)
            result: dict[str, str | None] = {"value": None}
            tk.Label(win, text=prompt, wraplength=420, justify="left").pack(
                anchor="w", padx=10, pady=(10, 4)
            )
            entry = tk.Entry(win, width=50)
            if initial:
                entry.insert(0, initial)
                entry.selection_range(0, "end")
            entry.pack(fill="x", padx=10, pady=(0, 4))

            def submit() -> None:
                result["value"] = entry.get()
                win.destroy()

            def cancel() -> None:
                win.destroy()

            buttons = tk.Frame(win)
            buttons.pack(pady=10)
            tk.Button(buttons, text="OK", command=submit, width=12).pack(side="left", padx=6)
            tk.Button(buttons, text="Cancel", command=cancel, width=12).pack(side="left", padx=6)
            win.protocol("WM_DELETE_WINDOW", cancel)
            _wire_dialog_keys(win, submit, cancel, blank=lambda: not entry.get().strip())
            entry.focus_set()
            _place_on_active_monitor(win, self.display, self.xauthority)
            win.focus_force()
            win.wait_window()
            return result["value"]

        return self.call(_do)

    def ack(self, title: str, text: str, button: str = "OK") -> None:
        """One button. Closing the window counts as dismissing it."""

        def _do() -> None:
            assert self._root is not None
            win = _new_dialog(self._root, title)
            tk.Label(win, text=text, justify="left", anchor="nw", wraplength=480).pack(
                anchor="w", padx=16, pady=(14, 8)
            )
            tk.Button(win, text=button, command=win.destroy, width=18).pack(pady=(0, 14))
            win.protocol("WM_DELETE_WINDOW", win.destroy)
            win.bind("<Escape>", lambda _event: win.destroy())
            win.bind("<Return>", lambda _event: win.destroy())
            _place_on_active_monitor(win, self.display, self.xauthority)
            win.focus_force()
            win.wait_window()

        self.call(_do)

    def message(self, title: str, text: str, kind: str = "info") -> None:
        def _do() -> None:
            assert self._root is not None
            if kind == "error":
                messagebox.showerror(title, text, parent=self._root)
            elif kind == "warning":
                messagebox.showwarning(title, text, parent=self._root)
            else:
                messagebox.showinfo(title, text, parent=self._root)

        self.call(_do)

    def scan_dialog(self) -> dict[str, Any] | None:
        def _do() -> dict[str, Any] | None:
            assert self._root is not None
            win = _new_dialog(self._root, "Disk Scan Results")
            result: dict[str, Any] = {"submitted": False}

            tk.Label(win, text="Results of disk scans:", font=("sans-serif", 10)).grid(
                row=0, column=0, sticky="w", padx=10, pady=10
            )
            chkdsk = tk.BooleanVar(value=False)
            sfc = tk.BooleanVar(value=False)
            dism = tk.BooleanVar(value=False)
            tk.Checkbutton(win, text="Did chkdsk pass?", variable=chkdsk).grid(
                row=1, column=0, sticky="w", padx=10
            )
            tk.Checkbutton(win, text="Did sfc /scannow pass?", variable=sfc).grid(
                row=2, column=0, sticky="w", padx=10
            )
            tk.Checkbutton(win, text="Did DISM complete successfully?", variable=dism).grid(
                row=3, column=0, sticky="w", padx=10
            )

            def submit() -> None:
                result["submitted"] = True
                result["chkdsk"] = chkdsk.get()
                result["sfc"] = sfc.get()
                result["dism"] = dism.get()
                win.destroy()

            def cancel() -> None:
                win.destroy()

            tk.Button(win, text="Submit", command=submit, width=12).grid(
                row=4, column=0, sticky="w", padx=10, pady=10
            )
            tk.Button(win, text="Cancel", command=cancel, width=12).grid(
                row=4, column=0, sticky="e", padx=10, pady=10
            )
            win.protocol("WM_DELETE_WINDOW", cancel)
            _wire_dialog_keys(
                win,
                submit,
                cancel,
                blank=lambda: not (chkdsk.get() or sfc.get() or dism.get()),
            )
            win.focus_force()
            _place_on_active_monitor(win, self.display, self.xauthority)
            win.wait_window()
            if not result.get("submitted"):
                return None
            return {
                "chkdsk_status": "CHKDSK Status: Passed" if result["chkdsk"] else "CHKDSK Status: Failed",
                "sfc_status": "SFC /scannow Status: Passed" if result["sfc"] else "SFC /scannow Status: Failed",
                "dism_status": "DISM Status: Passed" if result["dism"] else "DISM Status: Failed",
            }

        return self.call(_do)

    def schedule_dialog(self) -> dict[str, Any] | None:
        fields = [
            ("urgency", "Urgency of this request (update ticket priority):"),
            ("hours", "How many hours to schedule (note if unknown):"),
            ("remote_onsite", "Remote or onsite (note if unknown):"),
            ("engineer", "Recommended level of engineer (or specific skill set needed):"),
            ("participants", "Note specific participants needed if appropriate:"),
            ("confirm", "Should scheduling confirm with client or have you already confirmed? (YES/NO):"),
            ("downtime", "Downtime involved? YES/NO. If YES, how much, and when? (note if unknown):"),
        ]

        def _do() -> dict[str, Any] | None:
            assert self._root is not None
            win = _new_dialog(self._root, "Schedule Request Form")
            entries: dict[str, tk.Entry | tk.Text] = {}
            result: dict[str, Any] = {"submitted": False}

            row = 0
            for key, label in fields:
                tk.Label(win, text=label, wraplength=420, justify="left").grid(
                    row=row, column=0, sticky="w", padx=10, pady=(8, 0)
                )
                row += 1
                ent = tk.Entry(win, width=60)
                ent.grid(row=row, column=0, sticky="ew", padx=10)
                entries[key] = ent
                row += 1

            tk.Label(win, text="To-Do:").grid(row=row, column=0, sticky="w", padx=10, pady=(8, 0))
            row += 1
            todo = tk.Text(win, width=60, height=4)
            todo.grid(row=row, column=0, sticky="ew", padx=10)
            entries["todo"] = todo
            row += 1

            def submit() -> None:
                result["submitted"] = True
                for key, widget in entries.items():
                    if isinstance(widget, tk.Text):
                        result[key] = widget.get("1.0", "end").rstrip("\n")
                    else:
                        result[key] = widget.get()
                win.destroy()

            def cancel() -> None:
                win.destroy()

            btn_frame = tk.Frame(win)
            btn_frame.grid(row=row, column=0, pady=12)
            tk.Button(btn_frame, text="Submit", command=submit, width=12).pack(side="left", padx=6)
            tk.Button(btn_frame, text="Cancel", command=cancel, width=12).pack(side="left", padx=6)
            win.protocol("WM_DELETE_WINDOW", cancel)
            text_widgets = [w for w in entries.values() if isinstance(w, tk.Text)]
            _wire_dialog_keys(
                win,
                submit,
                cancel,
                text_widgets,
                blank=lambda: _fields_blank(list(entries.values())),
            )
            first = next(iter(entries.values()), None)
            if first is not None:
                first.focus_set()
            win.focus_force()
            _place_on_active_monitor(win, self.display, self.xauthority)
            win.wait_window()
            if not result.get("submitted"):
                return None
            result.pop("submitted", None)
            return result

        return self.call(_do)

    def multi_field_prompt(self, title: str, fields: list[dict[str, Any]]) -> dict[str, Any] | None:
        def _do() -> dict[str, Any] | None:
            assert self._root is not None
            if len(fields) == 1 and not fields[0].get("multiline"):
                val = simpledialog.askstring(
                    title, fields[0].get("label", "Value:"), parent=self._root
                )
                if val is None:
                    return None
                return {fields[0]["id"]: val}

            win = _new_dialog(self._root, title)
            widgets: dict[str, tk.Entry | tk.Text] = {}
            result: dict[str, Any] = {"submitted": False}
            row = 0
            for field in fields:
                tk.Label(win, text=field.get("label", field["id"])).grid(
                    row=row, column=0, sticky="w", padx=10, pady=(8, 0)
                )
                row += 1
                if field.get("multiline"):
                    w: tk.Entry | tk.Text = tk.Text(win, width=50, height=5)
                else:
                    w = tk.Entry(win, width=50)
                w.grid(row=row, column=0, padx=10)
                widgets[field["id"]] = w
                row += 1

            def submit() -> None:
                result["submitted"] = True
                for key, widget in widgets.items():
                    if isinstance(widget, tk.Text):
                        result[key] = widget.get("1.0", "end").rstrip("\n")
                    else:
                        result[key] = widget.get()
                win.destroy()

            def cancel() -> None:
                win.destroy()

            tk.Button(win, text="OK", command=submit).grid(row=row, column=0, sticky="w", padx=10, pady=10)
            tk.Button(win, text="Cancel", command=cancel).grid(row=row, column=0, sticky="e", padx=10, pady=10)
            win.protocol("WM_DELETE_WINDOW", cancel)
            text_widgets = [w for w in widgets.values() if isinstance(w, tk.Text)]
            _wire_dialog_keys(
                win,
                submit,
                cancel,
                text_widgets,
                blank=lambda: _fields_blank(list(widgets.values())),
            )
            first = next(iter(widgets.values()), None)
            if first is not None:
                first.focus_set()
            win.focus_force()
            _place_on_active_monitor(win, self.display, self.xauthority)
            win.wait_window()
            if not result.get("submitted"):
                return None
            result.pop("submitted", None)
            return result

        return self.call(_do)

    def choose(self, title: str, prompt: str, options: list[tuple[str, str]]) -> str | None:
        """Return the id of the chosen option, or None if cancelled."""
        if not options:
            return None

        def _do() -> str | None:
            assert self._root is not None
            win = _new_dialog(self._root, title)
            result: dict[str, str | None] = {"id": None}
            tk.Label(win, text=prompt, wraplength=420, justify="left").pack(
                anchor="w", padx=10, pady=(10, 4)
            )
            frame = tk.Frame(win)
            frame.pack(fill="both", expand=True, padx=10)
            scroll = tk.Scrollbar(frame)
            scroll.pack(side="right", fill="y")
            box = tk.Listbox(
                frame, height=min(12, len(options)), width=64, yscrollcommand=scroll.set
            )
            for _option_id, label in options:
                box.insert("end", label)
            box.pack(side="left", fill="both", expand=True)
            scroll.config(command=box.yview)
            box.selection_set(0)
            box.activate(0)

            def submit() -> None:
                selected = box.curselection()
                if not selected:
                    return
                result["id"] = options[selected[0]][0]
                win.destroy()

            def cancel() -> None:
                win.destroy()

            buttons = tk.Frame(win)
            buttons.pack(pady=10)
            tk.Button(buttons, text="OK", command=submit, width=12).pack(side="left", padx=6)
            tk.Button(buttons, text="Cancel", command=cancel, width=12).pack(side="left", padx=6)
            box.bind("<Double-Button-1>", lambda _event: submit())
            win.protocol("WM_DELETE_WINDOW", cancel)
            _wire_dialog_keys(win, submit, cancel)
            box.focus_set()
            _place_on_active_monitor(win, self.display, self.xauthority)
            win.focus_force()
            win.wait_window()
            return result["id"]

        return self.call(_do)

    def pick_sc_tool(self, tools: list, catalog=None) -> object | None:
        """Search the SC Tool Launcher catalog and return the tool to copy."""
        from .sclauncher import pick_tool

        def _do() -> object | None:
            assert self._root is not None
            return pick_tool(self._root, tools, self.display, self.xauthority, catalog)

        return self.call(_do)

    def keeper_panel_is_open(self) -> bool:
        return self._keeper_panel_open

    def keeper_panel_window_ids(self) -> set[int]:
        return set(self._keeper_panel_ids)

    def show_keeper_panel(
        self,
        *,
        title: str,
        login: str,
        password: str,
        notes: str,
        totp: Callable[[], str],
        on_fill: Callable[[str], None],
    ) -> None:
        """Show the always-on-top Keeper Fill panel. Returns as soon as it is visible."""

        def _do() -> None:
            assert self._root is not None
            win = self._keeper_panel
            if win is None or not _widget_exists(win):
                win = self._build_keeper_panel(on_fill)
                self._keeper_panel = win
            self._fill_keeper_panel(win, title, login, password, notes, totp)
            try:
                win.attributes("-topmost", True)
            except tk.TclError:
                pass
            win.deiconify()
            win.lift()
            self._remember_panel_ids(win)
            self._keeper_panel_open = True

        self.call(_do)

    def _build_keeper_panel(self, on_fill: Callable[[str], None]) -> tk.Toplevel:
        assert self._root is not None
        win = tk.Toplevel(self._root)
        win.title("Keeper Fill")
        win.configure(bg="#1f1f1f")
        win.attributes("-topmost", True)
        win.minsize(420, 360)
        win.grid_columnconfigure(0, weight=1)

        heading = tk.Label(
            win,
            text="",
            bg="#1f1f1f",
            fg="#f2f2f2",
            font=("sans-serif", 12, "bold"),
            anchor="w",
            wraplength=400,
            justify="left",
        )
        heading.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 6))
        win._keeper_heading = heading  # type: ignore[attr-defined]

        login = _keeper_row(win, 1, "Login", on_fill, "username")
        password = _keeper_row(win, 2, "Password", on_fill, "password", secret=True)
        token = _keeper_row(win, 3, "Two-factor code", on_fill, "totp")
        win._keeper_login = login  # type: ignore[attr-defined]
        win._keeper_password = password  # type: ignore[attr-defined]
        win._keeper_token = token  # type: ignore[attr-defined]

        tk.Label(win, text="Notes", bg="#1f1f1f", fg="#c8c8c8", anchor="w").grid(
            row=4, column=0, sticky="w", padx=12, pady=(8, 0)
        )
        notes = ScrolledText(
            win,
            height=6,
            wrap="word",
            bg="#2a2a2a",
            fg="#f2f2f2",
            insertbackground="#f2f2f2",
            relief="flat",
            font=("sans-serif", 10),
        )
        notes.grid(row=5, column=0, sticky="nsew", padx=12, pady=(2, 4))
        win.grid_rowconfigure(5, weight=1)
        win._keeper_notes = notes  # type: ignore[attr-defined]

        tk.Label(
            win,
            text="Ctrl+Alt+Shift+  L login    P password    T token",
            bg="#1f1f1f",
            fg="#9a9a9a",
            font=("sans-serif", 8),
            anchor="w",
        ).grid(row=7, column=0, sticky="ew", padx=12, pady=(0, 10))

        def remember_geometry(_event: tk.Event | None = None) -> None:
            if win.winfo_exists():
                self._keeper_panel_geometry = win.geometry()

        win.bind("<Configure>", remember_geometry)

        def closed() -> None:
            if self._keeper_totp_after and self._root is not None:
                try:
                    self._root.after_cancel(self._keeper_totp_after)
                except tk.TclError:
                    pass
            self._keeper_totp_after = None
            self._keeper_panel_ids = set()
            self._keeper_panel_open = False
            self._keeper_panel = None
            win.destroy()

        win.protocol("WM_DELETE_WINDOW", closed)
        if self._keeper_panel_geometry:
            win.geometry(self._keeper_panel_geometry)
        else:
            _place_on_active_monitor(win, self.display, self.xauthority)
        return win

    def _fill_keeper_panel(
        self,
        win: tk.Toplevel,
        title: str,
        login: str,
        password: str,
        notes: str,
        totp: Callable[[], str],
    ) -> None:
        win._keeper_heading.configure(text=title or "Keeper")  # type: ignore[attr-defined]
        _set_entry(win._keeper_login, login)  # type: ignore[attr-defined]
        _set_entry(win._keeper_password, password, secret=True)  # type: ignore[attr-defined]
        _set_entry(win._keeper_token, _safe_totp(totp))  # type: ignore[attr-defined]
        box: ScrolledText = win._keeper_notes  # type: ignore[attr-defined]
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", notes or "No notes")
        box.configure(state="disabled")
        if self._keeper_totp_after and self._root is not None:
            try:
                self._root.after_cancel(self._keeper_totp_after)
            except tk.TclError:
                pass
        self._schedule_totp(win, totp)

    def _schedule_totp(self, win: tk.Toplevel, totp: Callable[[], str]) -> None:
        assert self._root is not None

        def tick() -> None:
            if not _widget_exists(win):
                return
            _set_entry(win._keeper_token, _safe_totp(totp))  # type: ignore[attr-defined]
            self._keeper_totp_after = self._root.after(1000, tick)  # type: ignore[union-attr]

        self._keeper_totp_after = self._root.after(1000, tick)

    def _remember_panel_ids(self, win: tk.Toplevel) -> None:
        from .windowtitle import x_related_ids

        try:
            xid = int(win.winfo_id())
        except tk.TclError:
            self._keeper_panel_ids = set()
            return
        self._keeper_panel_ids = x_related_ids(self.display, xid)


def _widget_exists(widget: tk.Misc) -> bool:
    try:
        return bool(widget.winfo_exists())
    except tk.TclError:
        return False


def _safe_totp(totp: Callable[[], str]) -> str:
    try:
        return totp() or "—"
    except Exception:
        return "—"


def _set_entry(entry: tk.Entry, value: str, secret: bool = False) -> None:
    entry.configure(state="normal")
    entry.delete(0, "end")
    entry.insert(0, value)
    if secret:
        entry.configure(show="*")
        show = getattr(entry, "_show_button", None)
        if show is not None:
            show.configure(text="Show")
    entry.configure(state="readonly")


def _keeper_row(
    win: tk.Toplevel,
    row: int,
    label: str,
    on_fill: Callable[[str], None],
    which: str,
    secret: bool = False,
) -> tk.Entry:
    frame = tk.Frame(win, bg="#1f1f1f")
    frame.grid(row=row, column=0, sticky="ew", padx=12, pady=3)
    frame.grid_columnconfigure(1, weight=1)
    tk.Label(frame, text=label, bg="#1f1f1f", fg="#c8c8c8", width=16, anchor="w").grid(
        row=0, column=0, sticky="w"
    )
    entry = tk.Entry(
        frame,
        bg="#2a2a2a",
        fg="#f2f2f2",
        readonlybackground="#2a2a2a",
        relief="flat",
        font=("sans-serif", 10),
    )
    entry.grid(row=0, column=1, sticky="ew", padx=(0, 6))
    column = 2
    if secret:
        entry.configure(show="*")

        def toggle() -> None:
            hidden = bool(entry.cget("show"))
            entry.configure(state="normal", show="" if hidden else "*")
            entry.configure(state="readonly")
            show_button.configure(text="Hide" if hidden else "Show")

        show_button = tk.Button(frame, text="Show", command=toggle, width=6)
        show_button.grid(row=0, column=2, padx=(0, 4))
        entry._show_button = show_button  # type: ignore[attr-defined]
        column = 3
    tk.Button(frame, text="Fill", command=lambda: on_fill(which), width=6).grid(row=0, column=column)
    return entry
