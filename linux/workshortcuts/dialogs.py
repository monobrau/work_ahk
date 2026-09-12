"""Tkinter dialogs marshalled to a dedicated UI thread.

Use a separate DialogBridge per session so local Wayland prompts open on
Xwayland (:1) while xrdp prompts stay on DISPLAY=:10 — systemd --user often
has both in the environment at once.
"""

from __future__ import annotations

import logging
import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, simpledialog
from typing import Any, Callable

log = logging.getLogger(__name__)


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


def _wire_dialog_keys(
    win: tk.Toplevel,
    submit: Callable[[], None],
    cancel: Callable[[], None],
    text_widgets: list[tk.Text] | None = None,
) -> None:
    """Enter submits; Escape cancels. In Text widgets, Shift+Enter inserts a newline."""

    def on_return(_event: tk.Event | None = None) -> str:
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
            return simpledialog.askstring(title, prompt, initialvalue=initial, parent=self._root)

        return self.call(_do)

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
            win = tk.Toplevel(self._root)
            win.title("Disk Scan Results")
            win.attributes("-topmost", True)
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
            _wire_dialog_keys(win, submit, cancel)
            win.focus_force()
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
            win = tk.Toplevel(self._root)
            win.title("Schedule Request Form")
            win.attributes("-topmost", True)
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
            _wire_dialog_keys(win, submit, cancel, text_widgets)
            first = next(iter(entries.values()), None)
            if first is not None:
                first.focus_set()
            win.focus_force()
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

            win = tk.Toplevel(self._root)
            win.title(title)
            win.attributes("-topmost", True)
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
            _wire_dialog_keys(win, submit, cancel, text_widgets)
            first = next(iter(widgets.values()), None)
            if first is not None:
                first.focus_set()
            win.focus_force()
            win.wait_window()
            if not result.get("submitted"):
                return None
            result.pop("submitted", None)
            return result

        return self.call(_do)
