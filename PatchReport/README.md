# PatchReport

Central check-in collector for ScreenConnect remediation runs (VulnSoftwareUpdate, NemesIIS, and future scripts).

| Piece | Path | Role |
|-------|------|------|
| Collector | [server/](server/) | FastAPI + SQLite dashboard on lab `webapps` |
| Client | [client/Send-PatchCheckin.ps1](client/Send-PatchCheckin.ps1) | Best-effort PS 5.1 reporter (TLS 1.2, short timeout) |

Scripts accept optional `-ReportUrl` / `-ReportToken` / `-Client` (or env / `%ProgramData%\PatchReport\config.json`). When unset, reporting is skipped silently and exit codes / `RESULT:` lines are unchanged.

Deploy steps, Caddy snippet, and systemd unit: [server/deploy/linux/README.md](server/deploy/linux/README.md).
