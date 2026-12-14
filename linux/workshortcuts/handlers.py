"""Execute hotstring and hotkey rules."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any
from urllib.request import urlretrieve

from . import ai as ai_mod
from .clipboard import copy_image_file
from .clipboard import read_text as read_clipboard_text
from .config import Config
from .dialogs import DialogBridge
from .network import SessionKind, fetch_public_ip, open_path_with_fallback, open_url
from .rulestore import RuleStore, active_trigger, trigger_symbol
from .keeper_hotkeys import is_keeper_action
from .keeperservice import KeeperService
from .sclauncher import (
    OMARCHY_NOTE,
    UnsupportedTool,
    build_snippet,
    dismiss_omarchy_note,
    hide_open_launcher,
    omarchy_note_pending,
    parse_catalog,
    sc_tool_launcher_script,
)
from .template import TemplateEngine, tidy

log = logging.getLogger(__name__)

# Shared across evdev + X11 handlers in one process so a dual-fire cannot paste twice.
_inject_lock = threading.Lock()
_last_hotstring: tuple[float, str, str] | None = None
_HOTSTRING_DEBOUNCE_S = 0.4


def _allow_hotstring(rule_id: str, typed_trigger: str) -> bool:
    """Return False if the same trigger just fired (second backend / race)."""
    global _last_hotstring
    now = time.monotonic()
    with _inject_lock:
        if (
            _last_hotstring
            and _last_hotstring[1] == rule_id
            and _last_hotstring[2] == typed_trigger
            and now - _last_hotstring[0] < _HOTSTRING_DEBOUNCE_S
        ):
            return False
        _last_hotstring = (now, rule_id, typed_trigger)
        return True


class RuleHandler:
    def __init__(
        self,
        config: Config,
        store: RuleStore,
        injector: object,
        dialogs: DialogBridge,
        templates: TemplateEngine,
        session: SessionKind = "auto",
        keeper: KeeperService | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.injector = injector
        self.dialogs = dialogs
        self.templates = templates
        self.session = session
        self.keeper = keeper
        self.modifier_tracker: object | None = None
        self.keeper_ui: object | None = None
        self._cache_dir = Path(tempfile.gettempdir()) / "workshortcuts"
        self._cache_dir.mkdir(parents=True, exist_ok=True)

    def _open_url(self, url: str) -> None:
        open_url(url, session=self.session)

    def _prompt_open_url(
        self,
        title: str,
        prompt: str,
        *,
        base_key: str,
        blank_key: str | None = None,
    ) -> None:
        """Prompt for a value; append to base URL, or open blank/dashboard URL if empty.

        Cancel (None) does nothing. OK with empty/whitespace opens blank_key or base_key.
        """
        from urllib.parse import quote

        value = self.dialogs.input_box(title, prompt)
        if value is None:
            return
        value = value.strip()
        if value:
            url = self.config.get_url(base_key) + quote(value, safe="")
        else:
            url = self.config.get_url(blank_key or base_key)
        if not url:
            key = blank_key or base_key
            self.dialogs.message(title, f"{key} is empty in config.ini", "warning")
            return
        self._open_url(url)

    def handle_hotstring(self, rule_id: str, typed_trigger: str) -> None:
        rule = self.store.get_hotstring(rule_id)
        if not rule or not rule.get("enabled", True):
            return
        if not _allow_hotstring(rule_id, typed_trigger):
            log.info("Skipping duplicate hotstring %s (trigger=%r)", rule_id, typed_trigger)
            return
        log.info("Hotstring %s (trigger=%r, session=%s)", rule_id, typed_trigger, self.session)
        erase = len(typed_trigger)
        # Erase trigger immediately so the user sees it disappear.
        self.injector.backspace(erase)
        # Wayland/Electron often apply deletes asynchronously; typing too soon
        # lets a late backspace eat the first character of the expansion.
        # A question box that opens first steals the last backspace instead, which
        # leaves the first character of the trigger. For :sa that character is a colon.
        settle = max(0.08, 0.015 * erase + 0.04)
        if rule.get("prompt"):
            settle = max(settle, 0.2)
        time.sleep(settle)

        rtype = rule.get("type", "static")
        try:
            if rtype == "image":
                self._handle_image(rule)
                return
            if rtype == "action":
                self._handle_action(rule)
                return

            inputs = self._collect_inputs(rule)
            if inputs is None:
                return

            text = self._compose_text(rule, inputs)
            if text is not None:
                # Clean up awkward double blank lines from empty optional notes.
                text = tidy(text)
                # Dialogs steal focus; give the original window a moment back.
                if rule.get("prompt"):
                    time.sleep(0.12)
                self._inject_expansion(text)
        except Exception:
            log.exception("Hotstring %s failed", rule_id)
            self.dialogs.message("Work Shortcuts", f"Hotstring '{rule_id}' failed. See logs.", "error")

    def _inject_expansion(self, text: str) -> None:
        """Paste expansion via the active injector backend (uinput or X11)."""
        preview = text if len(text) <= 80 else text[:77] + "..."
        log.info("Injecting expansion (%d chars): %r", len(text), preview)
        self.injector.paste_text(text)

    def handle_hotkey(self, rule_id: str) -> None:
        rule = self.store.get_hotkey(rule_id)
        if not rule or not rule.get("enabled", True):
            return
        action = rule.get("action", "")
        if is_keeper_action(action):
            return
        log.info(
            "Hotkey %s (action=%s, combo=%r, session=%s)",
            rule_id,
            action,
            rule.get("combo"),
            self.session,
        )
        try:
            if action == "paste_text":
                text = str(rule.get("template") or "")
                if text:
                    self._inject_expansion(text)
                return
            getattr(self, f"_hk_{action}")()
        except AttributeError:
            log.error("Unknown hotkey action: %s", action)
        except Exception:
            log.exception("Hotkey %s failed", rule_id)

    def _collect_inputs(self, rule: dict[str, Any]) -> dict[str, Any] | None:
        prompt = rule.get("prompt") or {}
        form = prompt.get("form")
        if form == "scan":
            return self.dialogs.scan_dialog()
        if form == "schedule":
            return self.dialogs.schedule_dialog()
        fields = prompt.get("fields") or []
        if fields:
            return self.dialogs.multi_field_prompt(rule.get("description") or rule["id"], fields)
        return {}

    def _compose_text(self, rule: dict[str, Any], inputs: dict[str, Any]) -> str | None:
        rtype = rule.get("type", "static")
        ai_cfg = rule.get("ai") or {}
        use_ai = rtype == "ai" and ai_cfg.get("enabled")

        if use_ai:
            system = self.templates.render(ai_cfg.get("system", ""), inputs)
            user = self.templates.render(ai_cfg.get("user", ""), inputs)
            timeout = self.config.ai_timeout_s()
            generated = ai_mod.generate(system, user, timeout_s=timeout)
            if generated:
                return generated
            log.warning("AI failed for %s; using fallback_template", rule.get("id"))

        template = rule.get("fallback_template") if use_ai else rule.get("template")
        if use_ai and not template:
            template = rule.get("template")
        if not template and rtype == "ai":
            template = rule.get("fallback_template")
        if template is None:
            template = rule.get("template", "")
        # For AI rules with AI disabled, prefer fallback_template then template.
        if rtype == "ai" and not use_ai:
            template = rule.get("fallback_template") or rule.get("template", "")

        # Drop empty notes line artifacts: if notes empty, remove lone blank from {{input.notes}}
        extras = {"clipboard": read_clipboard_text()} if "{{clipboard}}" in (template or "") else {}
        rendered = self.templates.render(template or "", inputs, extras)
        if not (inputs.get("notes") or "").strip():
            rendered = rendered.replace("\n\n\n\n", "\n\n")
        return rendered

    def _handle_image(self, rule: dict[str, Any]) -> None:
        url = rule.get("image_url", "")
        name = rule.get("cache_name") or Path(url).name or "image.bin"
        path = self._cache_dir / name
        if not path.exists() or (time.time() - path.stat().st_mtime) > 7 * 86400:
            urlretrieve(url, path)
        copy_image_file(path)
        time.sleep(0.05)
        self.injector.paste_clipboard()

    def _handle_action(self, rule: dict[str, Any]) -> None:
        action = rule.get("action")
        if action == "fetch_ip":
            ip = fetch_public_ip(self.config)
            if ip.startswith("Error:"):
                self.dialogs.message("IP Lookup", ip, "error")
            else:
                self._inject_expansion(ip)
        elif action == "client_facing_prompt":
            self._inject_expansion("Give me a client facing communication:")
            tap = getattr(self.injector, "tap_combo", None)
            if tap:
                tap(["shift", "enter"])
        else:
            log.error("Unknown action %s", action)

    # --- Hotkey actions ---

    def _hk_open_soc_ticket(self) -> None:
        self._prompt_open_url(
            "Enter Barracuda XDR Ticket #",
            "SOC ticket number (leave blank for main dashboard):",
            base_key="soc_ticket_base",
            blank_key="soc_dashboard",
        )

    def _hk_open_cw_ticket(self) -> None:
        self._prompt_open_url(
            "Enter Manage Ticket #",
            "ConnectWise ticket number (leave blank for base URL):",
            base_key="connectwise_base",
        )

    def _hk_open_ip_lookup(self) -> None:
        self._prompt_open_url(
            "Enter IP",
            "IP address (leave blank for AbuseIPDB):",
            base_key="abuseipdb_base",
        )

    def _hk_open_virustotal(self) -> None:
        from urllib.parse import quote

        clip = read_clipboard_text().strip()
        if not clip:
            self.dialogs.message(
                "VirusTotal",
                "Clipboard is empty. Please copy a file hash first.",
                "warning",
            )
            return
        base = self.config.get(
            "URLs", "virustotal_file_base", "https://www.virustotal.com/gui/file/"
        )
        if not base:
            base = "https://www.virustotal.com/gui/file/"
        self._open_url(base + quote(clip, safe=""))

    def _hk_vuln_followup_email(self) -> None:
        from datetime import datetime

        from .vulnemail import build_vuln_followup, greeting_for_hour

        values = self.dialogs.multi_field_prompt(
            "Vulnerability scan follow-up",
            [
                {"id": "client_name", "label": "Client name:"},
                {"id": "client_email", "label": "Client email:"},
                {"id": "cc", "label": "CC email:"},
                {"id": "exec_summary", "label": "Executive Summary URL:"},
                {"id": "internal_scan", "label": "Internal Vulnerability Scan URL:"},
                {"id": "external_scan", "label": "External Vulnerability Scan URL:"},
                {"id": "total_hours", "label": "Total hours:"},
            ],
        )
        if not values:
            return
        name = str(values.get("client_name", "")).strip()
        email = str(values.get("client_email", "")).strip()
        hours = str(values.get("total_hours", "")).strip()
        if not name or not email or not hours:
            self.dialogs.message(
                "Vulnerability scan follow-up",
                "Please fill in Client Name, Client Email, and Total Hours.",
                "warning",
            )
            return
        now = datetime.now()
        mail = build_vuln_followup(
            client_name=name,
            greeting=greeting_for_hour(now.hour),
            exec_summary=str(values.get("exec_summary", "")),
            internal_scan=str(values.get("internal_scan", "")),
            external_scan=str(values.get("external_scan", "")),
            total_hours=hours,
            sender=self.config.get_user_name(),
            current_date=now.strftime("%m/%d/%Y"),
        )
        self._display_vuln_followup(
            to=email,
            cc=str(values.get("cc", "")).strip(),
            subject=mail["subject"],
            html=mail["html"],
        )

    def _display_vuln_followup(self, *, to: str, cc: str, subject: str, html: str) -> None:
        """Open the message in Outlook on Windows. Elsewhere, copy the HTML."""
        if sys.platform == "win32":
            try:
                import win32com.client  # type: ignore[import-not-found]

                outlook = win32com.client.Dispatch("Outlook.Application")
                message = outlook.CreateItem(0)
                message.To = to
                message.CC = cc
                message.Subject = subject
                message.HTMLBody = html
                message.Display()
                return
            except Exception:
                log.exception("Outlook follow-up failed; copying the message instead")
        from .clipboard import copy_text

        try:
            copy_text(html)
        except Exception:
            log.exception("Could not copy the vulnerability follow-up")
            self.dialogs.message(
                "Vulnerability scan follow-up",
                "Could not open Outlook or copy the message.",
                "warning",
            )
            return
        self.dialogs.message(
            "Vulnerability scan follow-up",
            "Copied the email. On Windows this hotkey opens it in Outlook.",
        )

    def _hk_open_cve_search(self) -> None:
        self._prompt_open_url(
            "CVE Search",
            "CVE id (leave blank for NVD):",
            base_key="nvd_cve_base",
        )

    def _hk_launch_exchange(self) -> None:
        # Prefer pwsh if available, else powershell.exe under wine is unlikely; use pwsh/local.
        shell = shutil.which("pwsh") or shutil.which("powershell") or shutil.which("gnome-terminal")
        if shutil.which("pwsh"):
            subprocess.Popen(["pwsh", "-NoExit", "-Command", "Connect-ExchangeOnline"])
        elif shutil.which("powershell"):
            subprocess.Popen(["powershell", "-NoExit", "-Command", "Connect-ExchangeOnline"])
        else:
            self.dialogs.message(
                "Exchange Online",
                "PowerShell (pwsh) not found. Install PowerShell to use this hotkey.",
                "warning",
            )

    def _hk_open_general_folder(self) -> None:
        home = Path.home()
        fallbacks = [
            str(home / "OneDrive - Your Company" / "General"),
            str(home / "OneDrive" / "General"),
            str(home / "Documents"),
        ]
        if not open_path_with_fallback(
            self.config.get_path("general_folder"), fallbacks, session=self.session
        ):
            self.dialogs.message("Folder Not Found", "Could not find General folder.", "warning")

    def toggle_sc_tool_launcher(self) -> None:
        """Show or hide the Linux picker. Same result as Ctrl+Alt+Shift+S."""
        from .launcher_toggle import is_launcher_enabled

        if not is_launcher_enabled():
            return
        if hide_open_launcher():
            return
        self._hk_open_sc_tool_launcher()

    def _hk_open_sc_tool_launcher(self) -> None:
        """Ctrl+Alt+Shift+S. Windows leaves this chord to ScToolLauncher.ahk."""
        if sys.platform == "win32":
            return
        from .launcher_toggle import is_launcher_enabled

        if not is_launcher_enabled():
            return
        script = sc_tool_launcher_script(self.config.get_path("sc_tool_launcher"))
        if script is None:
            self.dialogs.message(
                "SC Tool Launcher",
                "ScToolLauncher.ahk was not found in this repo. Set [Paths] sc_tool_launcher in config.ini.",
                "warning",
            )
            return
        tools = parse_catalog(script.read_text(encoding="utf-8"), include_help=True)
        if not any("Help" not in tool.flags for tool in tools):
            self.dialogs.message("SC Tool Launcher", "No tools were found in ScToolLauncher.ahk.", "warning")
            return
        if omarchy_note_pending():
            self.dialogs.ack("SC Tool Launcher", OMARCHY_NOTE, "You're welcome")
            dismiss_omarchy_note()
        choice = self.dialogs.pick_sc_tool(tools, script)
        if choice is None:
            return
        if "Help" in choice.tool.flags:
            return
        from .sclauncher import normalize_output_format, output_format_paste_hint

        fmt = normalize_output_format(getattr(choice, "output_format", "screenconnect"))
        try:
            snippet = build_snippet(
                choice.tool,
                scan=choice.scan,
                force=choice.force,
                include_browsers=choice.include_browsers,
                options=getattr(choice, "options", None),
                fields=getattr(choice, "fields", None),
                output_format=fmt,
            )
        except UnsupportedTool as exc:
            self.dialogs.message("SC Tool Launcher", str(exc), "warning")
            return
        from .clipboard import copy_text

        try:
            copy_text(snippet)
        except Exception:
            log.exception("wl-copy failed; trying the session clipboard")
            self.dialogs.copy_to_clipboard(snippet)
        mode = "scan" if choice.scan else "apply"
        self.dialogs.message(
            "SC Tool Launcher",
            f"Copied {choice.tool.name} ({mode}). {output_format_paste_hint(fmt)}",
        )

    def _hk_open_ahk_folder(self) -> None:
        home = Path.home()
        # On Linux, open this project's linux/ folder as a sensible default fallback.
        from .paths import LINUX_ROOT

        fallbacks = [
            str(home / "OneDrive - Your Company" / "Documents" / "AutoHotkey"),
            str(home / "Documents" / "AutoHotkey"),
            str(LINUX_ROOT),
        ]
        if not open_path_with_fallback(
            self.config.get_path("ahk_folder"), fallbacks, session=self.session
        ):
            self.dialogs.message("Folder Not Found", "Could not find scripts folder.", "warning")

    def _require_keeper(self) -> KeeperService | None:
        if self.keeper is None:
            self.dialogs.message("Keeper", "Keeper fill is not available.", "warning")
            return None
        return self.keeper

    def _hk_keeper_fill_macro(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.fill_macro(self)

    def _hk_keeper_search(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.search_and_fill(self)

    def _hk_keeper_fill_username(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.fill_field(self, "username")

    def _hk_keeper_copy_password(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.copy_password(self)

    def _hk_keeper_fill_password(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.fill_field(self, "password")

    def _hk_keeper_fill_totp(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.fill_field(self, "totp")

    def _hk_keeper_fill_url(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.fill_field(self, "url")

    def _hk_keeper_fill_paste(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.fill_field(self, "paste")

    def _hk_keeper_toggle_panel(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.toggle_panel(self)

    def _hk_keeper_ctrl_alt_del(self) -> None:
        keeper = self._require_keeper()
        if keeper is not None:
            keeper.send_ctrl_alt_del(self)

    def _hk_show_help(self) -> None:
        lines = ["WORK SHORTCUTS — SHORTCUT REFERENCE", ""]
        lines.append("HOTKEYS:")
        for hk in self.store.enabled_hotkeys():
            lines.append(f"  {hk.get('combo')} — {hk.get('description', hk.get('id'))}")
        lines.append("")
        symbol = trigger_symbol(self.config.get("Hotstrings", "trigger", ":"))
        lines.append(
            "A trigger that starts with : is typed with that character, or with the one character "
            "set under Config → Hotstrings → trigger. @iso and ntpconfig are not changed."
        )
        lines.append("HOTSTRINGS (type the trigger as shown):")
        for hs in self.store.enabled_hotstrings():
            shown = active_trigger(str(hs.get("trigger") or ""), symbol)
            lines.append(f"  {shown} — {hs.get('description', hs.get('id'))}")
        self.dialogs.message("Keyboard Shortcuts Reference", "\n".join(lines))
