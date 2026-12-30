# NemesIIS on ConnectWise Automate

Suite **v1.3.14**. Same download-and-run pattern as ScreenConnect: `Net.WebClient.DownloadFile` into `%ProgramData%\NemesIIS-Repair\`, then **64-bit** `powershell.exe -NoProfile -ExecutionPolicy Bypass -File`. Never use in-memory `DownloadString | iex` (Defender `Trojan:Win32/Commando.B!ml`).

Ready-to-paste blocks: [Automate-Commands.ps1](Automate-Commands.ps1). ScreenConnect snippets stay in [ScreenConnect-Commands.ps1](ScreenConnect-Commands.ps1).

## Which Automate function to use

| Function | Recommendation |
| --- | --- |
| **Execute Script -> PowerShell** | Preferred. Paste one block from `Automate-Commands.ps1`. The bootstrap itself may run as 32-bit under `LTSVC`; it always re-invokes SysNative/System32 64-bit PowerShell with `-File`. |
| **Shell / Execute** | If you must use Shell, call the 64-bit host explicitly: `%windir%\SysNative\WindowsPowerShell\v1.0\powershell.exe` (falls back to `System32` on 32-bit OS), with `-NoProfile -ExecutionPolicy Bypass -Command "..."` wrapping the same bootstrap. |
| Working directory | `%windir%\LTSvc` is fine. Scripts stage under `%ProgramData%\NemesIIS-Repair` and do not depend on cwd. |

Run as the Automate agent (`NT AUTHORITY\SYSTEM`). No logged-on user is required. Scripts never call `Read-Host` when `-Exit` is set or the host is non-interactive.

## Script variables (no quoting bugs)

Define Automate script variables, then leave the `@Name@` tokens in the pasted block:

| Variable | Purpose | Example |
| --- | --- | --- |
| `GitHubRef` | Branch or commit SHA in the raw GitHub URL | `main` or a full SHA |
| `ExtraSwitches` | Space-separated switches appended after `-File` | `-Reboot -SaveEvidence` |

Rules:

- Use an **argument array** (`$argList=@(...); & $ps @argList`) so values with spaces cannot break quoting.
- If a variable is unset, Automate may leave the literal `@ExtraSwitches@`. The bootstrap drops any token matching `^@[^@]+@$`.
- Prefer switch names the scripts already support (`-CheckOnly`, `-Reboot`, `-SaveEvidence`, `-InterimMitigate`, `-RotateAspKeys`, `-PauseDefenderDuringPatch`, ...). `-PauseDefenderDuringPatch` is opt-in and off by default; it only applies on Server 2016 when Defender is the active AV and Tamper Protection allows it. Valued options such as `-ConfirmHost SERVER` or `-GitHubRef <sha>` are supported: put them in `@ExtraSwitches@` as separate tokens (bootstrap appends them to `-File` args), or pass `-ExtraSwitches '-PublicFacing -ConfirmHost SERVER'` into the script (Repair/Check parse the next token as the value).

## Capturing RESULT into an Automate variable

Automate truncates long stdout into `%shellresult%`. Each run:

1. Writes a full log under `%ProgramData%\NemesIIS-Repair\Logs\`
2. Overwrites a small `%ProgramData%\NemesIIS-Repair\last-result.json`
3. Ends with a single machine-readable **`RESULT: ...` line as the final stdout line**

After the script step, set a variable from the captured output, for example:

```text
%shellresult%  ->  parse the last line that starts with RESULT:
```

PowerShell one-liner you can put in a following Execute Script step:

```powershell
$out = @'
%shellresult%
'@
$line = ($out -split "`r?`n" | Where-Object { $_ -match '^RESULT:' } | Select-Object -Last 1)
if (-not $line) { $line = 'RESULT: MISSING' }
# Store $line in an Automate script variable / EDF as needed
Write-Output $line
```

Or read the JSON EDF-style without depending on truncated stdout:

`%ProgramData%\NemesIIS-Repair\last-result.json` fields include `Result`, `ExitCode`, `Compromise`, `StrongIoc`, `LogPath`.

## Exit codes and RESULT values to branch on

### Check-NemesIIS.ps1

| Exit | RESULT prefix | Automate action |
| --- | --- | --- |
| **0** | `RESULT: NO_EVIDENCE_FOUND` | OK / clear monitor |
| **1** | `RESULT: REVIEW` | Ticket or tech review (leads, not proof) |
| **2** | `RESULT: INCOMPLETE` | Ticket: missing telemetry or not elevated |

### Repair-NemesIIS.ps1

| Exit | Meaning | RESULT / tokens to match |
| --- | --- | --- |
| **0** | Patched (or CheckOnly OK / keys-only OK); restart scheduled or not needed | `RESULT: exit=0 ...` |
| **1** | Error **or** high-confidence compromise | `RESULT: ALREADY_RUNNING` **or** `compromise=STRONG_IOC` / `ISOLATE AND REBUILD` **or** other error text |
| **2** | Fix missing / not published / `NEEDS_REVIEW` | `RESULT: exit=2 ...` (`oob=Missing` / `oob=NoFix` / `dotnet=NEEDS_REVIEW`) |
| **3** | Patched but restart still needed (`PendingRestart`) | `RESULT: exit=3 ...` and/or `restart=NEEDED` / `systemweb=PendingRestart` |

**Important:** exit `1` is used both for hard errors and for **STRONG_IOC**. Always inspect the RESULT line (or `last-result.json` -> `StrongIoc` / `Compromise`) before auto-closing a ticket:

| Signal | Meaning |
| --- | --- |
| `compromise=STRONG_IOC (ISOLATE AND REBUILD)` or `StrongIoc=true` | High-confidence NemesIIS IOCs. Create a high-priority ticket; do **not** treat patching as remediation. |
| `compromise=REVIEW (...)` | Generic Check REVIEW leads; reboot/key rotation are **not** blocked. |
| `compromise=NO_EVIDENCE_FOUND` | Preflight check found nothing. |
| `compromise=INCOMPLETE` | Preflight incomplete (telemetry gaps). |
| `RESULT: ALREADY_RUNNING` | Another repair instance holds the mutex. |

Suggested IF sketch:

1. If exit `0` -> success EDF / clear.
2. If RESULT contains `STRONG_IOC` or `ISOLATE` -> critical ticket + set EDF Compromise=IsolateRebuild.
3. Else if exit `3` or RESULT contains `restart=NEEDED` / `PendingRestart` -> schedule reboot maintenance / follow-up `-Reboot`.
4. Else if exit `2` -> ticket: missing patch / needs review.
5. Else if Check exit `1` / `RESULT: REVIEW` -> ticket: review CSV under `C:\Users\Public\NemesIIS-Check` (or Evidence folder).
6. Else -> ticket: script error; attach `%ProgramData%\NemesIIS-Repair\Logs\`.

## EDF / ticket on compromise

1. Run **Check** (or Repair `-CheckOnly`) on IIS servers.
2. On `STRONG_IOC` / exit 1 with Isolate language: set an Extra Data Field (e.g. `NemesIIS_Status=ISOLATE_AND_REBUILD`) and open a ticket with the `last-result.json` path and latest log path.
3. Preserve evidence under `%ProgramData%\NemesIIS-Repair\Evidence-*` (auto on strong IOCs; always with `-SaveEvidence`).
4. Do not auto-run `-Reboot` or `-RotateAspKeys` when `StrongIoc` is true; the script already blocks those.

## Timeouts

Repair apply can take a long time on Server 2016 (cumulative update). Set the Automate script timeout to at least **120 minutes** for apply, **30 minutes** for Check / CheckOnly.

## ScToolLauncher

The Windows/Linux SC Tool Launcher paste format selector includes **ConnectWise Automate** (DownloadFile + 64-bit `-File`, no `#!ps` / `#timeout` headers, ends with `exit $LASTEXITCODE`) alongside ScreenConnect and plain PowerShell. Ready-made NemesIIS blocks also stay in `Automate-Commands.ps1`.
