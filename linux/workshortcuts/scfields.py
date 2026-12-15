"""Typed fields and paste parsers for the Linux SC Tool Launcher.

Values stay in the dialog and in the copied snippet. Nothing here is written
to disk or logged.
"""

from __future__ import annotations

import configparser
import os
import re
from dataclasses import dataclass
from pathlib import Path

_TLS = (
    "try{[Net.ServicePointManager]::SecurityProtocol="
    "[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}"
)
_PORTAL = re.compile(r"(?i)^https://[^\s'/]+/?$")
_CS_COMPANY = re.compile(r"(?:^|[\s;])-c(?:=|\s+)[\"']?(\d+)", re.I)
_CS_ENV = re.compile(r"(?:^|[\s;])-e(?:=|\s+)[\"']?(\d+)", re.I)
_CS_TOKEN = re.compile(r"(?:^|[\s;])-j(?:=|\s+)[\"']?([^\s\"';]+)", re.I)
_MSI_URL = re.compile(r"(?i)^https?://([^/\s]+)/\S*InstallerToken=([0-9A-Fa-f]+)")
_CLIENT = re.compile(r"(?i)^Client:\s*(.+)$")
_LOCATION = re.compile(r"(?i)^Location:\s*(.+?)\s*\((\d+)\)\s*$")
_SERVER_SQ = re.compile(r"(?i)-Server\s+'([^']+)'")
_SERVER_DQ = re.compile(r'(?i)-Server\s+"([^"]+)"')
_LOC_ID = re.compile(r"(?i)-LocationID\s+(\d+)")
_TOKEN_SQ = re.compile(r"(?i)-Token\s+'([0-9A-Fa-f]+)'")
_TOKEN_DQ = re.compile(r'(?i)-Token\s+"([0-9A-Fa-f]+)"')
_REBOOT_AT = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$")
_STALE_LIMITS = {"Months": 120, "Weeks": 520, "Days": 3650}


@dataclass(frozen=True)
class InputSpec:
    key: str
    label: str
    kind: str
    default: str = ""
    choices: tuple[str, ...] = ()


def parse_product_multi(product_list: str) -> list[tuple[str, str]]:
    """Label/id pairs. A row without '=' is All and has an empty id."""
    rows: list[tuple[str, str]] = []
    for part in product_list.split("|"):
        item = part.strip()
        if not item:
            continue
        if "=" in item:
            label, ident = item.split("=", 1)
            rows.append((label.strip(), ident.strip()))
        else:
            rows.append((item, ""))
    return rows


def product_switch_value(selected_labels: list[str], rows: list[tuple[str, str]]) -> str:
    """Comma-separated catalog ids. All, or an empty selection, means the whole catalog."""
    if not selected_labels:
        return ""
    by_label = {label: ident for label, ident in rows}
    ids: list[str] = []
    for label in selected_labels:
        ident = by_label.get(label, "")
        if ident == "":
            return ""
        ids.append(ident)
    return ",".join(ids)


def parse_connectsecure_install_script(text: str) -> dict[str, str]:
    """Read -c, -e, and -j from an official ConnectSecure portal command."""
    company = _first(_CS_COMPANY, text)
    env_id = _first(_CS_ENV, text)
    token = _first(_CS_TOKEN, text)
    return {"company": company, "env": env_id, "token": token}


def parse_automate_deployment_ticket(text: str) -> dict[str, str]:
    """Read server, location, client, and MSI token from a deployment ticket."""
    server = loc_id = token = client = loc_name = ""
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        heading = line.strip("#* ").strip()
        client_match = _CLIENT.match(line)
        loc_match = _LOCATION.match(line)
        if client_match:
            client = client_match.group(1).strip()
        elif loc_match:
            loc_name = loc_match.group(1).strip()
            loc_id = loc_match.group(2)
        elif re.match(r"(?i)^MSI$", heading):
            section = "msi"
        elif re.match(r"(?i)^(Linux|Mac)\b", heading):
            section = "other"
        elif section == "msi" and not token:
            url_match = _MSI_URL.match(line)
            if url_match:
                server = url_match.group(1)
                token = url_match.group(2)
    if not server:
        server = _first(_SERVER_SQ, text) or _first(_SERVER_DQ, text)
    if not loc_id:
        loc_id = _first(_LOC_ID, text)
    if not token:
        token = _first(_TOKEN_SQ, text) or _first(_TOKEN_DQ, text)
    return {
        "server": server,
        "locationId": loc_id,
        "token": token,
        "client": client,
        "locationName": loc_name,
    }


def input_specs(flags: frozenset[str], product_list: str = "") -> list[InputSpec]:
    """Fields the Windows window shows for this tool, in the same order."""
    rows: list[InputSpec] = []
    if "SentinelOneInstall" in flags:
        rows.extend(
            (
                InputSpec("s1_token", "Site or group token (not saved)", "secret"),
                InputSpec("s1_path", "Installer path on the endpoint", "entry", r"C:\Windows\Temp\SentinelOneInstaller.exe"),
                InputSpec("s1_url", "Optional installer URL", "entry"),
                InputSpec("s1_quiet", "Quiet install", "check", "1"),
            )
        )
    if "SentinelOneUnload" in flags:
        rows.append(InputSpec("s1_pass", "Uninstall passphrase (not saved)", "secret"))
    if "ConnectSecure" in flags:
        rows.append(InputSpec("cs_script", "Paste the official install script", "lines"))
        rows.extend(
            (
                InputSpec("cs_company", "Company ID (-c)", "entry"),
                InputSpec("cs_env", "Environment ID (-e)", "entry"),
                InputSpec("cs_token", "Install token (-j, not saved)", "secret"),
            )
        )
        if "RunOnly" in flags:
            rows.append(
                InputSpec(
                    "cs_os",
                    "Operating system",
                    "choice",
                    "Windows",
                    ("Windows", "Mac", "Linux", "ARM", "ARM-32"),
                )
            )
    if "HuntressInstall" in flags:
        rows.extend(
            (
                InputSpec("huntress_acct", "Huntress account key (HUNTRESS_ACCOUNT_KEY)", "secret"),
                InputSpec("huntress_org", "Huntress organization key (client short name)", "entry"),
                InputSpec("huntress_tags", "Optional tags (comma-separated)", "entry"),
                InputSpec("huntress_reboot", "Reboot at (host local yyyy-MM-dd HH:mm)", "entry"),
            )
        )
    if "AutomateGpo" in flags:
        rows.extend(
            (
                InputSpec("auto_server", "Automate server", "entry", ""),
                InputSpec("auto_loc_id", "Location ID", "entry"),
                InputSpec("auto_token", "Windows MSI installer token (not saved)", "secret"),
                InputSpec("auto_client", "Client name", "entry"),
                InputSpec("auto_loc_name", "Location name", "entry", "Main"),
                InputSpec("auto_domain", "Domain", "entry"),
                InputSpec("auto_ou", "Target OU", "entry"),
                InputSpec("gpo_link", "Link at domain root + workstation WMI filter", "check", "1"),
            )
        )
    if "ScreenConnectGpo" in flags:
        rows.extend(
            (
                InputSpec("sc_msi", "ScreenConnect MSI path", "entry"),
                InputSpec("auto_client", "Client name", "entry"),
                InputSpec("auto_domain", "Domain", "entry"),
                InputSpec("auto_ou", "Target OU", "entry"),
                InputSpec("gpo_link", "Link at domain root + workstation WMI filter", "check", "1"),
            )
        )
    if "WebrootUninstallGpo" in flags:
        rows.extend(
            (
                InputSpec("auto_domain", "Domain", "entry"),
                InputSpec("auto_ou", "Target OU", "entry"),
                InputSpec("webroot_key", "Webroot keycode (not saved)", "secret"),
                InputSpec("gpo_link", "Link at domain root + workstation WMI filter", "check", "1"),
            )
        )
    if "EolAuditGpo" in flags:
        rows.extend(
            (
                InputSpec("auto_domain", "Domain", "entry"),
                InputSpec("auto_ou", "Target OU", "entry"),
                InputSpec("gpo_link", "Link at the domain root (includes servers)", "check", "1"),
            )
        )
    if "Domain" in flags:
        rows.extend(
            (
                InputSpec("domain_dc", "Domain controller", "entry"),
                InputSpec("domain_name", "AD domain", "entry"),
            )
        )
    if "RemoteOpsEnroll" in flags or "RemoteOpsRemove" in flags:
        rows.append(InputSpec("ro_portal", "RemoteOps portal URL", "entry"))
    if "RemoteOpsEnroll" in flags:
        rows.append(InputSpec("ro_token", "One-time token (not saved)", "secret"))
    if "DepMap" in flags:
        rows.extend(
            (
                InputSpec(
                    "depmap_url",
                    "DepMap URL (local-defaults.ini [DepMap] DepMapUrl=)",
                    "entry",
                ),
                InputSpec("depmap_token", "DepMap write token (not shown in logs)", "secret"),
                InputSpec("depmap_client", "Client / org label (-Client)", "entry"),
            )
        )
    if "AdReview" in flags:
        rows.extend(
            (
                InputSpec("ad_target", "Target tunnel address (Peer IP)", "entry"),
                InputSpec("ad_days", "Inactive days", "entry", "90"),
            )
        )
    if "StaleAge" in flags:
        rows.append(InputSpec("stale_amount", "Older than", "entry", "2"))
        rows.append(InputSpec("stale_unit", "Unit", "choice", "Months", ("Months", "Weeks", "Days")))
    if "ProductMulti" in flags and product_list:
        rows.append(
            InputSpec(
                "product",
                "Products (All, or Ctrl/Shift+click)",
                "multi",
                "",
                tuple(part.strip() for part in product_list.split("|") if part.strip()),
            )
        )
    elif "Product" in flags:
        rows.append(InputSpec("product", "Product", "entry"))
    if "ProductList" in flags and product_list:
        choices = tuple(part.strip() for part in product_list.split("|") if part.strip())
        if choices:
            rows.append(InputSpec("pup_family", "Family", "choice", choices[0], choices))
    if "Vendor" in flags:
        rows.append(InputSpec("vendor", "Vendor", "choice", "All", ("All", "Cylance", "Webroot")))
        rows.append(InputSpec("av_secret", "Cylance password or Webroot keycode (not saved)", "secret"))
    if "AspKeys" in flags:
        # NemesIIS InterimMitigate / ConvertExplicitKeys are option checkboxes
        # (sclauncher.option_specs), not typed fields here.
        rows.append(
            InputSpec(
                "asp_keys",
                "ASP.NET machine keys",
                "choice",
                "Off",
                ("Off", "Audit only", "Rotate with repair", "Rotate keys only"),
            )
        )
    return rows


def default_values(flags: frozenset[str], defaults_path: Path | None = None) -> dict[str, str]:
    """Prefill from local-defaults.ini and the environment. Blank stays blank."""
    values: dict[str, str] = {}
    if "SentinelOneInstall" in flags:
        values["s1_path"] = r"C:\Windows\Temp\SentinelOneInstaller.exe"
        values["s1_quiet"] = "1"
    if "HuntressInstall" in flags:
        account = os.environ.get("HUNTRESS_ACCOUNT_KEY", "").strip()
        if not account:
            account = _ini_get(defaults_path, "Huntress", "AccountKey")
        if account:
            values["huntress_acct"] = account
    if "AutomateGpo" in flags:
        values["auto_server"] = _ini_get(defaults_path, "Automate", "Server") or ""
        values["auto_loc_name"] = "Main"
        values["gpo_link"] = "1"
    if "ScreenConnectGpo" in flags or "WebrootUninstallGpo" in flags or "EolAuditGpo" in flags:
        values["gpo_link"] = "1"
    if "RemoteOpsEnroll" in flags or "RemoteOpsRemove" in flags:
        portal = _ini_get(defaults_path, "RemoteOps", "Portal")
        if portal:
            values["ro_portal"] = portal
    if "DepMap" in flags:
        url = (os.environ.get("DEPMAP_URL") or "").strip()
        if not url:
            url = _ini_get(defaults_path, "DepMap", "DepMapUrl")
        if url:
            values["depmap_url"] = url
        token = (os.environ.get("DEPMAP_TOKEN") or "").strip()
        if not token:
            token = _ini_get(defaults_path, "DepMap", "DepMapToken")
        if token:
            values["depmap_token"] = token
        client = (os.environ.get("DEPMAP_CLIENT") or "").strip()
        if not client:
            client = _ini_get(defaults_path, "DepMap", "Client")
        if client:
            values["depmap_client"] = client
    if "AdReview" in flags:
        values["ad_days"] = "90"
    if "StaleAge" in flags:
        values["stale_amount"] = "2"
        values["stale_unit"] = "Months"
    if "ConnectSecure" in flags and "RunOnly" in flags:
        values["cs_os"] = "Windows"
    if "Vendor" in flags:
        values["vendor"] = "All"
    if "AspKeys" in flags:
        values["asp_keys"] = "Off"
    return values


def prepare_fields(
    flags: frozenset[str],
    fields: dict[str, str] | None,
    defaults_path: Path | None = None,
) -> dict[str, str]:
    """Defaults, then typed values, then a complete pasted install script."""
    merged = default_values(flags, defaults_path)
    for key, value in (fields or {}).items():
        text = "" if value is None else str(value).strip()
        if text:
            merged[key] = text
    script = merged.get("cs_script", "")
    if "ConnectSecure" in flags and script:
        parsed = parse_connectsecure_install_script(script)
        if not parsed["company"] or not parsed["env"] or not parsed["token"]:
            raise ValueError(
                "Could not find -c, -e, and -j in that install script. "
                "Paste the portal PowerShell command, or clear the script box and fill the three fields."
            )
        merged["cs_company"] = parsed["company"]
        merged["cs_env"] = parsed["env"]
        merged["cs_token"] = parsed["token"]
    return merged


def validate_fields(flags: frozenset[str], fields: dict[str, str], *, scan: bool, options: frozenset[str]) -> None:
    """Same required values the Windows copy button demands."""
    if "ConnectSecure" in flags and not scan:
        if not fields.get("cs_company") or not fields.get("cs_env") or not fields.get("cs_token"):
            raise ValueError(
                "Paste the official install script, or fill Company ID, Environment ID, and Install Token. "
                "Nothing is saved in the launcher."
            )
    if "SentinelOneUnload" in flags and not fields.get("s1_pass"):
        raise ValueError("Enter the SentinelOne uninstall passphrase (nothing is saved), then copy again.")
    if "SentinelOneInstall" in flags:
        if not fields.get("s1_token"):
            raise ValueError("Paste the SentinelOne site/group token (nothing is saved), then copy again.")
        if not fields.get("s1_path"):
            raise ValueError("Set the installer path on the endpoint (EXE or MSI).")
    if "HuntressInstall" in flags:
        account = fields.get("huntress_acct", "")
        if len(account) != 32 or not fields.get("huntress_org"):
            raise ValueError(
                "Needs a 32-character Huntress Account Key and an Organization Key. "
                "Account key comes from HUNTRESS_ACCOUNT_KEY; set the org key (client short name)."
            )
        if "AutoReboot" in options and not _REBOOT_AT.match(fields.get("huntress_reboot", "")):
            raise ValueError("Pick a reboot date/time as yyyy-MM-dd HH:mm (endpoint local time).")
    if "AutomateGpo" in flags:
        loc = fields.get("auto_loc_id", "")
        if not fields.get("auto_server") or not loc.isdigit() or not fields.get("auto_token"):
            raise ValueError(
                "Needs Automate server hostname, numeric Location ID, and the Windows MSI installer token. "
                "Nothing is saved in the launcher."
            )
        if not scan and not fields.get("auto_client"):
            raise ValueError("Set the client name so the GPO and NETLOGON folder are identifiable.")
    if "RemoteOpsEnroll" in flags or "RemoteOpsRemove" in flags:
        if not _PORTAL.match(fields.get("ro_portal", "")):
            raise ValueError(
                "Set the RemoteOps portal URL (https://host). "
                "Put it under [RemoteOps] Portal= in local-defaults.ini to prefill it."
            )
        if "RemoteOpsEnroll" in flags and not fields.get("ro_token"):
            raise ValueError("Paste the one-time token from the RemoteOps portal (nothing is saved), then copy again.")
    if "AdReview" in flags:
        target = fields.get("ad_target", "")
        days = fields.get("ad_days", "")
        if not target or re.search(r"[\s']", target):
            raise ValueError("Set the target's tunnel address (Peer IP on the RemoteOps portal).")
        if not days.isdigit() or not 1 <= int(days) <= 3650:
            raise ValueError("Inactive days must be a number from 1 to 3650.")
    if "StaleAge" in flags and not _stale_arg(fields):
        raise ValueError("Older than must be 1 to 120 months, 1 to 520 weeks, or 1 to 3650 days.")


def append_field_switches(
    flags: frozenset[str],
    parts: list[str],
    fields: dict[str, str],
    *,
    scan: bool,
    product_list: str = "",
) -> None:
    """Switches the Windows BuildSwitches adds from typed fields."""
    if "EolAuditGpo" in flags:
        parts.append("-Action Watch")
        _push_quoted(parts, "-Domain", fields.get("auto_domain", ""))
        if scan:
            parts.append("-DryRun")
        elif fields.get("auto_ou"):
            _push_quoted(parts, "-TargetOU", fields["auto_ou"])
        elif fields.get("gpo_link", "1") == "1":
            parts.append("-LinkToDomain")
    if "Vendor" in flags:
        vendor = fields.get("vendor", "All").strip() or "All"
        if vendor != "All":
            parts.append(f"-Vendor {vendor}")
        secret = fields.get("av_secret", "")
        if secret and vendor == "Cylance":
            _push_quoted(parts, "-CylancePassword", secret)
        elif secret and vendor == "Webroot":
            _push_quoted(parts, "-WebrootKeyCode", secret)
        if not scan and "-Force" not in parts:
            parts.append("-Force")
    if "Product" in flags or "ProductMulti" in flags:
        product = fields.get("product", "")
        if product:
            if " " in product or "+" in product:
                parts.append(f'-Product "{product}"')
            else:
                parts.append(f"-Product {product}")
    if "ProductList" in flags:
        family = fields.get("pup_family", "")
        first = product_list.split("|", 1)[0].strip() if product_list else ""
        if family and family not in {first, "All on host", "All catalog"}:
            parts.append(f"-Name {family}")
    if "Domain" in flags:
        _push_quoted(parts, "-DomainController", fields.get("domain_dc", ""))
        _push_quoted(parts, "-Domain", fields.get("domain_name", ""))
    if "ConnectSecure" in flags and not scan:
        _push_quoted(parts, "-CompanyId", fields.get("cs_company", ""))
        _push_quoted(parts, "-EnvironmentId", fields.get("cs_env", ""))
        _push_quoted(parts, "-InstallToken", fields.get("cs_token", ""))
    if "SentinelOneInstall" in flags:
        _push_quoted(parts, "-SiteToken", fields.get("s1_token", ""))
        _push_quoted(parts, "-InstallerPath", fields.get("s1_path", ""))
        _push_quoted(parts, "-InstallerUrl", fields.get("s1_url", ""))
        if fields.get("s1_quiet", "1") == "1":
            parts.append("-Quiet")
    if "AutomateGpo" in flags:
        _push_quoted(parts, "-Server", fields.get("auto_server", ""))
        if fields.get("auto_loc_id"):
            parts.append(f"-LocationID {fields['auto_loc_id']}")
        _push_quoted(parts, "-Token", fields.get("auto_token", ""))
        _push_quoted(parts, "-ClientName", fields.get("auto_client", ""))
        _push_quoted(parts, "-LocationName", fields.get("auto_loc_name", ""))
        _push_quoted(parts, "-Domain", fields.get("auto_domain", ""))
        if scan:
            parts.append("-DryRun")
        elif fields.get("auto_ou"):
            _push_quoted(parts, "-TargetOU", fields["auto_ou"])
        elif fields.get("gpo_link", "1") == "1":
            parts.append("-LinkToDomain")
    if "ScreenConnectGpo" in flags:
        _push_quoted(parts, "-MsiPath", fields.get("sc_msi", ""))
        _push_quoted(parts, "-ClientName", fields.get("auto_client", ""))
        _push_quoted(parts, "-Domain", fields.get("auto_domain", ""))
        if scan:
            parts.append("-DryRun")
        elif fields.get("auto_ou"):
            _push_quoted(parts, "-TargetOU", fields["auto_ou"])
        elif fields.get("gpo_link", "1") == "1":
            parts.append("-LinkToDomain")
    if "WebrootUninstallGpo" in flags:
        _push_quoted(parts, "-Domain", fields.get("auto_domain", ""))
        _push_quoted(parts, "-KeyCode", fields.get("webroot_key", ""))
        if scan:
            parts.append("-DryRun")
        elif fields.get("auto_ou"):
            _push_quoted(parts, "-TargetOU", fields["auto_ou"])
        elif fields.get("gpo_link", "1") == "1":
            parts.append("-LinkToDomain")
    if "AdReview" in flags:
        _push_quoted(parts, "-ComputerName", fields.get("ad_target", ""))
        if fields.get("ad_days"):
            parts.append(f"-InactiveDays {fields['ad_days']}")
    if "StaleAge" in flags:
        arg = _stale_arg(fields)
        if arg:
            parts.append(arg)
    if "AspKeys" in flags:
        mode = (fields.get("asp_keys") or "Off").strip() or "Off"
        if mode == "Audit only":
            parts.append("-AuditAspKeysOnly")
            while "-CheckOnly" in parts:
                parts.remove("-CheckOnly")
            while "-Reboot" in parts:
                parts.remove("-Reboot")
        elif mode == "Rotate with repair" and not scan:
            parts.append("-RotateAspKeys")
        elif mode == "Rotate keys only":
            parts.append("-RotateAspKeysOnly")
            while "-CheckOnly" in parts:
                parts.remove("-CheckOnly")
            while "-Reboot" in parts:
                parts.remove("-Reboot")
    if "DepMap" in flags:
        _push_quoted(parts, "-DepMapUrl", fields.get("depmap_url", ""))
        _push_quoted(parts, "-DepMapToken", fields.get("depmap_token", ""))
        _push_quoted(parts, "-Client", fields.get("depmap_client", ""))


def special_body(
    flags: frozenset[str],
    fields: dict[str, str],
    *,
    scan: bool,
    options: frozenset[str],
    ps5: str,
) -> tuple[str, bool] | None:
    """Bodies Windows builds instead of downloading the GitHub script.

    The bool is true when the string is already a full clipboard snippet.
    """
    if "ConnectSecure" in flags and "RunOnly" in flags and fields.get("cs_os", "Windows") not in ("", "Windows"):
        return _connectsecure_shell(fields), True
    if "HuntressInstall" in flags:
        if "AutoReboot" in options:
            return _huntress_schedule_body(fields), False
        return _huntress_inline_body(fields, force="Force" in options), False
    if "SentinelOneUnload" in flags:
        return _sentinelone_unload_body(fields.get("s1_pass", "")), False
    if "RemoteOpsEnroll" in flags or "RemoteOpsRemove" in flags:
        return _remoteops_body(flags, fields, ps5), False
    return None


def catalog_defaults_path(script: Path | None) -> Path | None:
    if script is None:
        return None
    path = script.parent / "local-defaults.ini"
    return path if path.is_file() else None


def _connectsecure_shell(fields: dict[str, str]) -> str:
    os_name = fields.get("cs_os", "Linux")
    install = (
        f" -c {_shell_quote(fields.get('cs_company', ''))}"
        f" -e {_shell_quote(fields.get('cs_env', ''))}"
        f" -j {_shell_quote(fields.get('cs_token', ''))} -i"
    )
    if os_name == "Mac":
        body = (
            'macurl=$(curl -L -s -g "https://configuration.myconnectsecure.com/api/v4/configuration/agentlink?ostype=darwinpkg" | tr -d \'"\'); '
            "sudo curl $macurl -o cybercnsagent_darwin.pkg; sudo installer -pkg ./cybercnsagent_darwin.pkg -target /; "
            "sudo /opt/install.sh"
        )
    elif os_name == "Linux":
        body = (
            'linuxurl=$(curl -L -s -g "https://configuration.myconnectsecure.com/api/v4/configuration/agentlink?ostype=linux" | tr -d \'"\'); '
            "curl $linuxurl -o cybercnsagent_linux; chmod +x cybercnsagent_linux; sudo ./cybercnsagent_linux"
        )
    elif os_name == "ARM-32":
        body = (
            'armurl=$(curl -L -s -g "https://configuration.myconnectsecure.com/api/v4/configuration/agentlink?ostype=arm32" | tr -d \'"\'); '
            "curl $armurl -o cybercnsagent_arm; chmod +x cybercnsagent_arm; sudo ./cybercnsagent_arm"
        )
    else:
        body = (
            'armurl=$(curl -L -s -g "https://configuration.myconnectsecure.com/api/v4/configuration/agentlink?ostype=arm" | tr -d \'"\'); '
            "curl $armurl -o cybercnsagent_arm; chmod +x cybercnsagent_arm; sudo ./cybercnsagent_arm"
        )
    note = "# NOTE: Install token is embedded in this clipboard snippet only. Do not paste into tickets/git. Run as root."
    return f"#!sh\n#timeout=600000\n#maxlength=200000\n{body}{install}\n{note}"


def _huntress_inline_body(fields: dict[str, str], *, force: bool) -> str:
    acct = _ps(fields.get("huntress_acct", ""))
    org = _ps(fields.get("huntress_org", ""))
    tags = _ps(fields.get("huntress_tags", ""))
    end_skip = "exit 0"
    end_ok = "exit $p.ExitCode"
    if force:
        wipe = (
            "Write-Output '=== Rip and replace (no reboot) ==='; "
            "foreach($n in @('HuntressRio','HuntressUpdater','HuntressAgent','Huntmon')){ Stop-Service $n -Force -EA SilentlyContinue }; "
            "$tk= if(Test-Path -LiteralPath ($env:SystemRoot+'\\SysNative\\taskkill.exe')){ $env:SystemRoot+'\\SysNative\\taskkill.exe' } "
            "else { $env:SystemRoot+'\\System32\\taskkill.exe' }; "
            "foreach($im in @('HuntressInstaller.exe','HuntressAgent.exe','HuntressUpdater.exe','HuntressRio.exe','Huntmon.exe'))"
            "{ Write-Output ($tk+' /F /T /IM '+$im); & $tk /F /T /IM $im }; "
            "$dirs=@((Join-Path $env:ProgramFiles 'Huntress'),(Join-Path ${env:ProgramFiles(x86)} 'Huntress')); "
            "foreach($d in $dirs){ $u=Join-Path $d 'Uninstall.exe'; if(Test-Path -LiteralPath $u){ Write-Output ('Running '+$u+' /S'); "
            "$up=Start-Process -FilePath $u -ArgumentList '/S' -PassThru; $w=0; while($up -and -not $up.HasExited -and $w -lt 45)"
            "{ Start-Sleep -Seconds 3; $w+=3; try{$up.Refresh()}catch{} } } }; Start-Sleep -Seconds 2; "
            "foreach($im in @('HuntressInstaller.exe','HuntressAgent.exe','HuntressUpdater.exe','HuntressRio.exe')){ & $tk /F /T /IM $im | Out-Null }; "
            "$left=@(Get-Process | Where-Object { $_.Name -like '*Huntress*' -and -not $_.HasExited }); "
            "if($left.Count -gt 0){ $left | ForEach-Object { Write-Output ('STILL ALIVE '+$_.Name+' PID '+[string]$_.Id) }; "
            "Write-Output 'Live Huntress process still running; install may hang. Use Schedule option or reboot.' }; "
            "foreach($d in $dirs){ if(Test-Path -LiteralPath $d){ Remove-Item -LiteralPath $d -Recurse -Force -EA SilentlyContinue; "
            "Write-Output ('Removed '+$d) } }; "
            "foreach($k in @('HKLM:\\SOFTWARE\\Huntress Labs','HKLM:\\SOFTWARE\\WOW6432Node\\Huntress Labs'))"
            "{ if(Test-Path $k){ Remove-Item $k -Recurse -Force -EA SilentlyContinue; Write-Output ('Removed '+$k) } }; "
            "foreach($n in @('HuntressRio','HuntressUpdater','HuntressAgent','Huntmon')){ sc.exe delete $n | Out-Null }; "
            "Write-Output 'Wipe done; installing in this session (no reboot)'; "
        )
        skip = "if($svc){Write-Output ('Service HuntressAgent: '+[string]$svc.Status+' (will wipe)')}; "
    else:
        wipe = ""
        skip = (
            "if($svc){Write-Output ('Service HuntressAgent: '+[string]$svc.Status); "
            "Write-Output 'Huntress agent already present. Skipping. Check Rip and replace.'; "
            f"{end_skip}}}; Write-Output 'Service HuntressAgent: not found'; "
            "foreach($e in $exes){if($e -and (Test-Path -LiteralPath $e)){Write-Output ('Leftover '+$e+' (no service; continuing install)')}}; "
        )
    head = (
        f"{_TLS}; $acct='{acct}'; $org='{org}'; $tags='{tags}'; "
        "if(-not $acct -or $acct.Length -ne 32){throw ('Bad Huntress account key length '+[string]$acct.Length+' (need 32).')}; "
        "$svc=Get-Service -Name HuntressAgent -EA SilentlyContinue; "
        "$exes=@((Join-Path $env:ProgramFiles 'Huntress\\HuntressAgent.exe'),"
        "(Join-Path ${env:ProgramFiles(x86)} 'Huntress\\HuntressAgent.exe')); "
    )
    install = (
        "$out=Join-Path $env:TEMP 'HuntressInstaller.exe'; "
        "Write-Output ('Downloading Huntress installer (update.huntress.io, key length '+[string]$acct.Length+')'); "
        "$wc=New-Object Net.WebClient; $wc.DownloadFile(('https://update.huntress.io/download/'+$acct+'/HuntressInstaller.exe'),$out); "
        "if(-not(Test-Path -LiteralPath $out) -or ((Get-Item -LiteralPath $out).Length -eq 0)){throw 'Huntress download failed or 0 bytes'}; "
        "Write-Output ('Downloaded '+[string]((Get-Item -LiteralPath $out).Length)+' bytes'); "
        "$q=[char]34; $a=('/ACCT_KEY='+$q+$acct+$q+' /ORG_KEY='+$q+$org+$q); if($tags){$a+=' /TAGS='+$q+$tags+$q}; $a+=' /S'; "
        "Write-Output 'Installing with official /ACCT_KEY= (heartbeat every 10s; no reboot)'; "
        "$p=Start-Process -FilePath $out -ArgumentList $a -PassThru; if(-not $p){throw 'Start-Process returned no installer process'}; "
        "Write-Output ('Installer PID '+[string]$p.Id); $n=0; while(-not $p.HasExited -and $n -lt 240)"
        "{ Start-Sleep -Seconds 10; $n+=10; try{$p.Refresh()}catch{}; Write-Output ('Installing... '+[string]$n+'s PID '+[string]$p.Id) }; "
        "$log='C:\\Windows\\Temp\\HuntressInstaller.log'; if(-not $p.HasExited){ "
        "Write-Output 'Installer still running after 240s (not killed). Check services and log.'; "
        "if(Test-Path -LiteralPath $log){ Write-Output ('--- '+$log+' ---'); Get-Content -LiteralPath $log | Select-Object -Last 20 | "
        "ForEach-Object { Write-Output $_ } }; Get-Service -Name HuntressAgent -EA SilentlyContinue | "
        "ForEach-Object { Write-Output ('Service HuntressAgent: '+[string]$_.Status) }; "
    )
    tail = (
        " }; Write-Output ('Installer exit '+[string]$p.ExitCode); "
        "if(Test-Path -LiteralPath $log){ Write-Output ('--- '+$log+' ---'); Get-Content -LiteralPath $log | Select-Object -Last 15 | "
        "ForEach-Object { Write-Output $_ } }; Get-Service -Name HuntressAgent -EA SilentlyContinue | "
        "ForEach-Object { Write-Output ('Service HuntressAgent: '+[string]$_.Status) }; "
        "Remove-Item -LiteralPath $out -Force -EA SilentlyContinue; "
    )
    return head + wipe + skip + install + end_skip + tail + end_ok


def _huntress_schedule_body(fields: dict[str, str]) -> str:
    acct = _ps(fields.get("huntress_acct", ""))
    org = _ps(fields.get("huntress_org", ""))
    tags = _ps(fields.get("huntress_tags", ""))
    reboot_at = _ps(fields.get("huntress_reboot", ""))
    job_lines = [
        "try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor 3072}catch{}",
        "function L($m){ Add-Content -LiteralPath C:\\Windows\\Temp\\Huntress-SC-Install.log -Value ((Get-Date -Format s)+' '+$m) }",
        "L 'Huntress-SC-Install start'",
        f"$acct='{acct}'",
        f"$org='{org}'",
        f"$tags='{tags}'",
        "$force=$true",
        (
            "if($force){ L 'wipe'; foreach($n in @('HuntressRio','HuntressUpdater','HuntressAgent','Huntmon'))"
            "{ Stop-Service $n -Force -EA SilentlyContinue }; "
            "$tk= if(Test-Path ($env:SystemRoot+'\\SysNative\\taskkill.exe')){ $env:SystemRoot+'\\SysNative\\taskkill.exe' } "
            "else { $env:SystemRoot+'\\System32\\taskkill.exe' }; "
            "foreach($im in @('HuntressInstaller.exe','HuntressAgent.exe','HuntressUpdater.exe','HuntressRio.exe')){ & $tk /F /T /IM $im }; "
            "foreach($d in @((Join-Path $env:ProgramFiles 'Huntress'),(Join-Path ${env:ProgramFiles(x86)} 'Huntress')))"
            "{ $u=Join-Path $d 'Uninstall.exe'; if(Test-Path $u){ Start-Process $u -ArgumentList '/S' -Wait -EA SilentlyContinue }; "
            "if(Test-Path $d){ Remove-Item $d -Recurse -Force -EA SilentlyContinue } }; "
            "foreach($k in @('HKLM:\\SOFTWARE\\Huntress Labs','HKLM:\\SOFTWARE\\WOW6432Node\\Huntress Labs'))"
            "{ if(Test-Path $k){ Remove-Item $k -Recurse -Force -EA SilentlyContinue } }; "
            "foreach($n in @('HuntressRio','HuntressUpdater','HuntressAgent','Huntmon')){ sc.exe delete $n | Out-Null }; L 'wipe done' }"
        ),
        "$out=Join-Path $env:TEMP 'HuntressInstaller.exe'",
        "L 'download'",
        "$wc=New-Object Net.WebClient",
        "$wc.DownloadFile(('https://update.huntress.io/download/'+$acct+'/HuntressInstaller.exe'),$out)",
        "if(-not(Test-Path $out) -or ((Get-Item $out).Length -eq 0)){ L 'download failed'; exit 4 }",
        "L ('downloaded '+[string]((Get-Item $out).Length))",
        "$q=[char]34; $a=('/ACCT_KEY='+$q+$acct+$q+' /ORG_KEY='+$q+$org+$q); if($tags){$a+=' /TAGS='+$q+$tags+$q}; $a+=' /S'",
        "L 'start installer'",
        "$p=Start-Process -FilePath $out -ArgumentList $a -PassThru",
        "$n=0; while($p -and -not $p.HasExited -and $n -lt 900){ Start-Sleep 15; $n+=15; try{$p.Refresh()}catch{}; L ('installing '+[string]$n+'s') }",
        "if($p -and -not $p.HasExited){ L 'installer still running after 900s' } elseif($p){ L ('installer exit '+[string]$p.ExitCode) }",
        "Get-Service HuntressAgent -EA SilentlyContinue | ForEach-Object { L ('service '+[string]$_.Status) }",
        "L 'Huntress-SC-Install end'",
    ]
    quoted_lines = "".join(f"; $L+={_ps_quote(line)}" for line in job_lines)
    return (
        f"{_TLS}; $acct='{acct}'; $org='{org}'; $tags='{tags}'; $force=$true; $rebootAt='{reboot_at}'"
        "; if(-not $acct -or $acct.Length -ne 32){throw 'Bad Huntress account key length'}"
        "; if(-not $rebootAt){throw 'Set $rebootAt to host-local yyyy-MM-dd HH:mm'}"
        "; $when=Get-Date $rebootAt"
        "; $sec=[int][math]::Ceiling(($when-(Get-Date)).TotalSeconds)"
        "; if($sec -lt 60){throw ('Reboot time is in the past or <60s: '+$rebootAt+' host now '+(Get-Date -Format 'yyyy-MM-dd HH:mm'))}"
        "; if(-not $force){ $svc=Get-Service -Name HuntressAgent -EA SilentlyContinue; if($svc){Write-Output ('Already installed: '+[string]$svc.Status); exit 0} }"
        "; $job='C:\\Windows\\Temp\\Huntress-SC-Install.ps1'; $clean='C:\\Windows\\Temp\\Huntress-SC-Cleanup.ps1'"
        "; $L=@()"
        f"{quoted_lines}"
        "; Set-Content -LiteralPath $job -Value $L -Encoding ASCII"
        "; $C=@('Start-Sleep -Seconds 1800','Get-Process HuntressInstaller -EA SilentlyContinue | Stop-Process -Force -EA SilentlyContinue',"
        "'Remove-Item -LiteralPath C:\\Windows\\Temp\\HuntressInstaller.exe -Force -EA SilentlyContinue',"
        "'Remove-Item -LiteralPath C:\\Windows\\Temp\\Huntress-SC-Install.ps1 -Force -EA SilentlyContinue',"
        "'schtasks.exe /Delete /TN HuntressSC-Install /F','schtasks.exe /Delete /TN HuntressSC-Cleanup /F',"
        "'Remove-Item -LiteralPath C:\\Windows\\Temp\\Huntress-SC-Cleanup.ps1 -Force -EA SilentlyContinue')"
        "; Set-Content -LiteralPath $clean -Value $C -Encoding ASCII"
        "; $ps= if(Test-Path -LiteralPath ($env:SystemRoot+'\\SysNative\\WindowsPowerShell\\v1.0\\powershell.exe'))"
        "{ $env:SystemRoot+'\\SysNative\\WindowsPowerShell\\v1.0\\powershell.exe' } "
        "else { $env:SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' }"
        "; $trInstall=($ps+' -NoProfile -ExecutionPolicy Bypass -File '+$job)"
        "; $trClean=($ps+' -NoProfile -ExecutionPolicy Bypass -File '+$clean)"
        "; schtasks.exe /Create /TN HuntressSC-Install /RU SYSTEM /RL HIGHEST /SC ONCE /ST 23:59 /F /TR $trInstall"
        "; schtasks.exe /Create /TN HuntressSC-Cleanup /RU SYSTEM /RL HIGHEST /SC ONCE /ST 23:59 /F /TR $trClean"
        "; schtasks.exe /Run /TN HuntressSC-Install"
        "; schtasks.exe /Run /TN HuntressSC-Cleanup"
        "; shutdown.exe /r /t $sec /c ('Huntress SC reboot '+$rebootAt)"
        "; Write-Output ('Scheduled HuntressSC-Install + Cleanup (+30 min). Reboot at '+$rebootAt+' (in '+[string]$sec+'s). "
        "Abort: shutdown /a. Log: C:\\Windows\\Temp\\Huntress-SC-Install.log'); exit 0"
    )


def _ps_quote(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _sentinelone_unload_body(passphrase: str) -> str:
    collapsed = re.sub(r"\s+", " ", passphrase.strip())
    escaped = _ps(collapsed)
    return (
        '$ctl=$null; $svc=Get-CimInstance Win32_Service -Filter "Name=\'SentinelAgent\'" -EA SilentlyContinue; '
        "if($svc.PathName){ $raw=$svc.PathName; if($raw.StartsWith([char]34)){ $exe=$raw.Split([char]34)[1] } "
        "else { $exe=($raw -split ' ')[0] }; $cand=Join-Path (Split-Path -Parent $exe) 'SentinelCtl.exe'; "
        "if(Test-Path -LiteralPath $cand){ $ctl=Get-Item -LiteralPath $cand } }; "
        "if(-not $ctl){ $ctl=Get-ChildItem -LiteralPath 'C:\\Program Files\\SentinelOne' -Filter SentinelCtl.exe "
        "-Recurse -EA SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1 }; "
        "if(-not $ctl){ throw 'SentinelCtl.exe was not found' }; "
        f"& $ctl.FullName unload -slam -k '{escaped}'; "
        "if($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0){ exit $LASTEXITCODE }"
    )


def _remoteops_body(flags: frozenset[str], fields: dict[str, str], ps5: str) -> str:
    portal = _ps(fields.get("ro_portal", "").strip().rstrip("/"))
    if "RemoteOpsEnroll" in flags:
        token = _ps(fields.get("ro_token", ""))
        return f"{ps5}{_TLS}; irm '{portal}/s.ps1' | iex; Start-RemoteOps -Token '{token}'"
    return (
        f"{ps5}{_TLS}; $f=Join-Path $env:ProgramData 'RemoteOps\\remoteops-remove.ps1'; "
        f"try{{$s=irm '{portal}/remoteops-remove.ps1'}}catch{{$s=$null}}; "
        "if($s){iex $s} elseif(Test-Path -LiteralPath $f){& $f} "
        "else {throw 'Portal unreachable and no local remoteops-remove.ps1'}"
    )


def _stale_arg(fields: dict[str, str]) -> str:
    amount = fields.get("stale_amount", "2").strip() or "2"
    unit = fields.get("stale_unit", "Months").strip() or "Months"
    if unit not in _STALE_LIMITS or not amount.isdigit():
        return ""
    number = int(amount)
    if not 1 <= number <= _STALE_LIMITS[unit]:
        return ""
    return f"-{unit} {number}"


def _push_quoted(parts: list[str], name: str, value: str) -> None:
    text = value.strip()
    if text:
        parts.append(f"{name} '{_ps(text)}'")


def _ps(value: str) -> str:
    return value.replace("'", "''")


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\\''") + "'"


def _ini_get(path: Path | None, section: str, key: str) -> str:
    if path is None or not path.is_file():
        return ""
    parser = configparser.ConfigParser()
    try:
        parser.read(path, encoding="utf-8")
    except configparser.Error:
        return ""
    return parser.get(section, key, fallback="").strip()


def _first(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text)
    return match.group(1) if match else ""
