"""Vulnerability-scan follow-up email from the Outlook hotkey in keys_hark.ahk."""

from __future__ import annotations


def greeting_for_hour(hour: int) -> str:
    if hour < 12:
        return "Good morning"
    if hour < 18:
        return "Good afternoon"
    return "Good evening"


def _esc(value: str) -> str:
    return (
        value.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("'", "&#39;")
    )


def build_vuln_followup(
    *,
    client_name: str,
    greeting: str,
    exec_summary: str,
    internal_scan: str,
    external_scan: str,
    total_hours: str,
    sender: str,
    current_date: str,
) -> dict[str, str]:
    """HTML body and subject. Blank report links are left out."""
    links = []
    if exec_summary.strip():
        links.append(f"<li><a href='{_esc(exec_summary.strip())}'>Executive Summary</a></li>")
    if internal_scan.strip():
        links.append(f"<li><a href='{_esc(internal_scan.strip())}'>Internal Vulnerability Scan</a></li>")
    if external_scan.strip():
        links.append(f"<li><a href='{_esc(external_scan.strip())}'>External Vulnerability Scan</a></li>")

    html = "<html><body>"
    html += f"<p>{_esc(greeting)} {_esc(client_name)},</p>"
    html += "<p>Below is a summary of the vulnerabilities discussed and the corresponding decisions made regarding remediation efforts.</p>"
    html += "<p><b>**Paste Your Summary Here**</b></p>"
    html += "<p>We appreciate your commitment to security. If you have any further questions or if additional clarification is needed, please feel free to reach out.</p>"
    html += "<p>Here are the reports that I was using today:</p>"
    html += "<ul>" + "".join(links) + "</ul>"
    html += (
        f"<p>I will submit this for quoting with starting labor at {_esc(total_hours)} hours. "
        "If quoted time is exceeded, a PCO (project change order) will be submitted.</p>"
    )
    html += "<p>If you find yourself in need of answers and/or assistance, please let us know.</p>"
    html += f"<p>Best regards,<br>{_esc(sender)}</p>"
    html += "</body></html>"
    return {
        "subject": f"Vulnerability Scan Follow-up - {current_date}",
        "html": html,
    }
