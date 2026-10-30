"""Look for new commits on this checkout's upstream branch, and fast-forward to them on request.

Nothing here changes a file unless ``apply`` is called. Git never prompts: no terminal prompt, and
Git Credential Manager is told not to open a window (it would on every check otherwise).

On Omarchy, where ``git`` may be missing and the GitHub CLI is installed, the same check and
fast-forward go through ``gh`` instead.
"""

from __future__ import annotations

import configparser
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from .paths import REPO_ROOT

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_FETCH_TIMEOUT_S = 90
_PULL_TIMEOUT_S = 120
# apply() refuses any other origin. Tests replace this with the temporary remote.
PINNED_ORIGINS = (
    "https://github.com/monobrau/work_ahk",
    "https://github.com/monobrau/work_ahk.git",
    "git@github.com:monobrau/work_ahk.git",
    "ssh://git@github.com/monobrau/work_ahk.git",
)


class UpdateError(Exception):
    """The message is safe to show the user."""


@dataclass(frozen=True)
class UpdateStatus:
    behind: int  # commits upstream that this checkout does not have
    ahead: int  # commits here that upstream does not have
    head: str  # upstream's newest commit
    subjects: tuple[str, ...]  # the newest few new commits, newest first


def _git(*args: str, timeout: int = 30) -> str:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    try:
        done = subprocess.run(
            ["git", "-C", str(REPO_ROOT), *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            env=env,
            check=False,
            creationflags=_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise UpdateError("Git is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdateError("Git took too long to answer") from exc
    if done.returncode:
        detail = [line.strip() for line in (done.stderr or "").splitlines() if line.strip()]
        raise UpdateError(detail[-1][:200] if detail else f"git {args[0]} failed")
    return done.stdout.rstrip()  # not strip: git status starts its lines with a space


@dataclass(frozen=True)
class _Checkout:
    root: Path
    git_dir: Path
    branch: str
    sha: str
    owner: str
    repo: str


def _on_omarchy() -> bool:
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        return False
    for line in text.splitlines():
        if line.startswith("ID="):
            return line.split("=", 1)[1].strip().strip('"') == "omarchy"
    return False


def _gh_executable() -> str | None:
    """The GitHub CLI, including Omarchy's mise shim when the service PATH does not have it."""
    found = shutil.which("gh")
    if found:
        return found
    if not _on_omarchy():
        return None
    shim = Path.home() / ".local" / "share" / "mise" / "shims" / "gh"
    return str(shim) if shim.is_file() else None


def _git_dir(root: Path) -> Path | None:
    git = root / ".git"
    if git.is_dir():
        return git
    if not git.is_file():
        return None
    line = git.read_text(encoding="utf-8").strip()
    if not line.startswith("gitdir: "):
        return None
    path = Path(line[8:].strip())
    if not path.is_absolute():
        path = root / path
    return path if path.is_dir() else None


def _read_ref(git_dir: Path, ref: str) -> str | None:
    loose = git_dir / ref
    if loose.is_file():
        return loose.read_text(encoding="utf-8").strip()
    packed = git_dir / "packed-refs"
    if not packed.is_file():
        return None
    for line in packed.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#") or line.startswith("^"):
            continue
        sha, name = line.split(" ", 1)
        if name == ref:
            return sha
    return None


def _github_owner_repo(url: str) -> tuple[str, str] | None:
    text = url.strip()
    for prefix in ("https://github.com/", "ssh://git@github.com/", "git@github.com:"):
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    else:
        return None
    if text.endswith(".git"):
        text = text[:-4]
    owner, _, repo = text.partition("/")
    if not owner or not repo or "/" in repo:
        return None
    return owner, repo


def _omarchy_checkout() -> _Checkout | None:
    """This Omarchy checkout, when git is absent and gh can sync it. None means use git, or nothing."""
    if shutil.which("git") or not _on_omarchy() or _gh_executable() is None:
        return None
    git_dir = _git_dir(REPO_ROOT)
    if git_dir is None:
        return None
    try:
        head = (git_dir / "HEAD").read_text(encoding="utf-8").strip()
        parser = configparser.ConfigParser(interpolation=None)
        parser.read(git_dir / "config", encoding="utf-8")
    except OSError:
        return None
    if not head.startswith("ref: refs/heads/"):
        return None
    branch = head[len("ref: refs/heads/"):]
    sha = _read_ref(git_dir, f"refs/heads/{branch}")
    section = f'branch "{branch}"'
    if sha is None or not parser.has_section(section):
        return None
    remote = parser.get(section, "remote", fallback="")
    merge = parser.get(section, "merge", fallback="")
    if merge != f"refs/heads/{branch}" or not parser.has_section(f'remote "{remote}"'):
        return None
    names = _github_owner_repo(parser.get(f'remote "{remote}"', "url", fallback=""))
    if names is None:
        return None
    return _Checkout(REPO_ROOT, git_dir, branch, sha, names[0], names[1])


def _gh(*args: str, timeout: int = 30, binary: bool = False) -> str | bytes:
    gh = _gh_executable()
    if not gh:
        raise UpdateError("GitHub CLI is not installed")
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    env["GH_PROMPT_DISABLED"] = "1"
    try:
        done = subprocess.run(
            [gh, *args],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=not binary,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            env=env,
            check=False,
            creationflags=_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise UpdateError("GitHub CLI is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise UpdateError("GitHub CLI took too long to answer") from exc
    if done.returncode:
        detail = [line.strip() for line in (done.stderr or "").splitlines() if line.strip()]
        raise UpdateError(detail[-1][:200] if detail else f"gh {args[0]} failed")
    return done.stdout if binary else done.stdout.rstrip()


def _gh_json(path: str) -> object:
    try:
        return json.loads(str(_gh("api", "--silent", path, timeout=_FETCH_TIMEOUT_S)))
    except json.JSONDecodeError as exc:
        raise UpdateError("GitHub CLI did not return the repository") from exc


def _api(owner: str, repo: str, *rest: str) -> str:
    parts = ["repos", urllib.parse.quote(owner, safe=""), urllib.parse.quote(repo, safe="")]
    parts.extend(urllib.parse.quote(part, safe="") for part in rest)
    return "/".join(parts)


def _blob_sha(path: Path) -> str:
    data = os.readlink(path).encode() if path.is_symlink() else path.read_bytes()
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def _tree(checkout: _Checkout, sha: str) -> dict[str, str]:
    payload = _gh_json(f"{_api(checkout.owner, checkout.repo, 'git', 'trees', sha)}?recursive=1")
    if not isinstance(payload, dict) or payload.get("truncated"):
        raise UpdateError("Could not read the whole repository tree")
    blobs: dict[str, str] = {}
    for entry in payload.get("tree", []):
        if isinstance(entry, dict) and entry.get("type") == "blob" and entry.get("path") and entry.get("sha"):
            blobs[str(entry["path"])] = str(entry["sha"])
    return blobs


def _tracked_edits(checkout: _Checkout, blobs: dict[str, str]) -> list[str]:
    edits: list[str] = []
    root = checkout.root.resolve()
    for rel, sha in blobs.items():
        path = (checkout.root / rel)
        try:
            if path.resolve().relative_to(root) and (not path.exists() or _blob_sha(path) != sha):
                edits.append(rel)
        except (OSError, ValueError):
            edits.append(rel)
    return edits


def _remote_status(checkout: _Checkout) -> tuple[str, int, int, tuple[str, ...], list[str]]:
    """Upstream sha, how far behind, how far ahead, subjects, and changed paths."""
    commit = _gh_json(_api(checkout.owner, checkout.repo, "commits", checkout.branch))
    if not isinstance(commit, dict) or not commit.get("sha"):
        raise UpdateError("GitHub CLI did not return the upstream commit")
    upstream = str(commit["sha"])
    if upstream == checkout.sha:
        return upstream, 0, 0, (), []
    compared = _gh_json(f"{_api(checkout.owner, checkout.repo, 'compare')}/{checkout.sha}...{urllib.parse.quote(checkout.branch, safe='')}")
    if not isinstance(compared, dict):
        raise UpdateError("GitHub CLI did not return the comparison")
    behind = int(compared.get("ahead_by") or 0)  # commits on the branch that this checkout lacks
    ahead = int(compared.get("behind_by") or 0)
    commits = [item for item in compared.get("commits", []) if isinstance(item, dict)]
    subjects = tuple(
        str(item.get("commit", {}).get("message", "")).splitlines()[0]
        for item in reversed(commits[-5:])
        if str(item.get("commit", {}).get("message", "")).splitlines()
    )
    files = [str(item["filename"]) for item in compared.get("files", []) if isinstance(item, dict) and item.get("filename")]
    return upstream, behind, ahead, subjects, files


def _apply_archive(checkout: _Checkout, upstream: str, previous: dict[str, str]) -> None:
    blob = _gh("api", "--silent", f"{_api(checkout.owner, checkout.repo, 'tarball', upstream)}", timeout=_PULL_TIMEOUT_S, binary=True)
    if not isinstance(blob, bytes):
        raise UpdateError("GitHub CLI did not return the archive")
    root = checkout.root.resolve()
    arrived: set[str] = set()
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "repo.tar.gz"
        archive.write_bytes(blob)
        with tarfile.open(archive) as tar:
            for member in tar.getmembers():
                parts = Path(member.name).parts
                if len(parts) < 2 or ".." in parts:
                    continue
                rel = Path(*parts[1:]).as_posix()
                target = (checkout.root / rel).resolve()
                try:
                    target.relative_to(root)
                except ValueError:
                    continue
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                extracted = tar.extractfile(member)
                if extracted is None:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                if target.is_symlink():
                    target.unlink()
                target.write_bytes(extracted.read())
                arrived.add(rel)
    for rel in previous:
        if rel in arrived:
            continue
        path = (checkout.root / rel).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            continue
        if path.is_file() or path.is_symlink():
            path.unlink()
    ref = checkout.git_dir / "refs" / "heads" / checkout.branch
    ref.parent.mkdir(parents=True, exist_ok=True)
    ref.write_text(upstream + "\n", encoding="utf-8")


def _omarchy_gh_check() -> UpdateStatus:
    checkout = _omarchy_checkout()
    if checkout is None:
        raise UpdateError("Git is not installed")
    upstream, behind, ahead, subjects, _files = _remote_status(checkout)
    return UpdateStatus(behind, ahead, upstream, subjects)


def _omarchy_gh_apply() -> list[str]:
    checkout = _omarchy_checkout()
    if checkout is None:
        raise UpdateError("Git is not installed")
    upstream, behind, ahead, _subjects, files = _remote_status(checkout)
    if ahead:
        raise UpdateError("Could not update: this copy has commits the remote lacks.")
    if not behind:
        return []
    edits = _tracked_edits(checkout, _tree(checkout, checkout.sha))
    if edits:
        shown = ", ".join(edits[:3]) + (f" and {len(edits) - 3} more" if len(edits) > 3 else "")
        raise UpdateError(f"Local changes are in the way ({shown}). Commit or stash them, then update.")
    try:
        _gh("repo", "sync", "--branch", checkout.branch, timeout=_PULL_TIMEOUT_S)
    except UpdateError as exc:
        text = str(exc).lower()
        # gh updates a local checkout with git. When that binary is missing, or gh refuses
        # only because of untracked files, replace the tracked files from the archive instead.
        if "diverg" in text:
            raise UpdateError(f"Could not update: {exc}") from exc
        if "git" not in text and "untracked" not in text and "uncommitted" not in text:
            raise UpdateError(f"Could not update: {exc}") from exc
        _apply_archive(checkout, upstream, _tree(checkout, checkout.sha))
    return files


def available() -> bool:
    """True when this folder is a git checkout whose branch has an upstream, so there is something to check."""
    if shutil.which("git"):
        if not (REPO_ROOT / ".git").exists():
            return False
        try:
            _git("rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}")
        except UpdateError:
            return False
        return True
    return _omarchy_checkout() is not None


def check() -> UpdateStatus:
    """Fetch, then compare with the upstream branch. Raises UpdateError (offline, no key, ...)."""
    if not shutil.which("git"):
        return _omarchy_gh_check()
    _git("fetch", "--quiet", timeout=_FETCH_TIMEOUT_S)
    ahead, behind = (int(n) for n in _git("rev-list", "--left-right", "--count", "HEAD...@{u}").split())
    subjects = _git("log", "--format=%s", "-n", "5", "HEAD..@{u}").splitlines() if behind else []
    return UpdateStatus(behind, ahead, _git("rev-parse", "@{u}"), tuple(subjects))


def _normalize_origin(url: str) -> str:
    text = url.strip().rstrip("/")
    if text.endswith(".git"):
        text = text[:-4]
    if text.startswith("git@"):
        host, _, path = text[4:].partition(":")
        text = f"{host}/{path}"
    elif "://" in text:
        parsed = urllib.parse.urlparse(text)
        host = parsed.hostname or ""
        text = f"{host}{parsed.path}".rstrip("/")
    return text.lower()


def _origin_allowed(url: str) -> bool:
    if "*" in PINNED_ORIGINS:
        return True
    wanted = {_normalize_origin(item) for item in PINNED_ORIGINS}
    return _normalize_origin(url) in wanted


def _check_origin() -> None:
    url = _git("remote", "get-url", "origin")
    if not _origin_allowed(url):
        raise UpdateError("This checkout's origin is not the Work Shortcuts repository. The update was not applied.")


def _hook_names() -> list[str]:
    hooks = REPO_ROOT / ".git" / "hooks"
    if not hooks.is_dir():
        return []
    names = []
    for path in sorted(hooks.iterdir()):
        if not path.is_file() or path.suffix == ".sample" or path.stat().st_size == 0:
            continue
        names.append(path.name)
    return names


def _rollback_path() -> Path:
    return REPO_ROOT / ".git" / "workshortcuts-rollback"


def rollback() -> None:
    """Return the checkout to the commit recorded before the last update."""
    path = _rollback_path()
    try:
        ref = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise UpdateError("There is no update to undo.") from exc
    if not ref:
        raise UpdateError("There is no update to undo.")
    _git("reset", "--hard", ref)


def apply() -> list[str]:
    """Fast-forward to the upstream branch. Returns the files that changed. Raises UpdateError."""
    if not shutil.which("git"):
        return _omarchy_gh_apply()
    _check_origin()
    hooks = _hook_names()
    if hooks:
        shown = ", ".join(hooks[:3])
        raise UpdateError(f"Git hooks are installed ({shown}). Remove them, then update.")
    dirty = [line[3:] for line in _git("status", "--porcelain", "--untracked-files=no").splitlines()]
    if dirty:
        shown = ", ".join(dirty[:3]) + (f" and {len(dirty) - 3} more" if len(dirty) > 3 else "")
        raise UpdateError(f"Local changes are in the way ({shown}). Commit or stash them, then update.")
    before = _git("rev-parse", "HEAD")
    try:
        _rollback_path().write_text(before + "\n", encoding="utf-8")
    except OSError:
        raise UpdateError("Could not record the current version, so the update was not applied.")
    try:
        _git("pull", "--ff-only", "--quiet", timeout=_PULL_TIMEOUT_S)
    except UpdateError as exc:
        raise UpdateError(f"Could not update: {exc}") from exc
    after = _git("rev-parse", "HEAD")
    return _git("diff", "--name-only", before, after).splitlines() if before != after else []


def autohotkey_changed(files: list[str]) -> bool:
    return any(name.lower().endswith(".ahk") for name in files)


_WINDOWS_RESTART = (
    "import subprocess, sys, time\n"
    "pid, python, folder, ahk, script = sys.argv[1:6]\n"
    "time.sleep(1)\n"
    "subprocess.run(['taskkill', '/PID', pid, '/T', '/F'], capture_output=True)\n"
    "time.sleep(2)\n"
    "if ahk and script:\n"
    "    subprocess.Popen([ahk, '/restart', script], creationflags=0x08000008)\n"
    "else:\n"
    "    subprocess.Popen([python, '-m', 'workshortcuts.keeper_win'], cwd=folder, creationflags=0x08000008)\n"
)


def windows_shortcuts() -> tuple[str, str]:
    """AutoHotkey v2 and this repo's main script. ("", "") when either is not on this machine."""
    script = REPO_ROOT / "main.ahk"
    if sys.platform != "win32" or not script.is_file():
        return "", ""
    candidates = [Path(os.environ.get("LOCALAPPDATA") or "") / "Programs/AutoHotkey/v2/AutoHotkey64.exe"]
    program_files = os.environ.get("ProgramFiles")
    if program_files:
        candidates.append(Path(program_files) / "AutoHotkey/v2/AutoHotkey64.exe")
    for path in candidates:
        if path.is_file():
            return str(path), str(script)
    found = shutil.which("AutoHotkey64.exe")
    return (found, str(script)) if found else ("", "")


_WINDOWS_QUIT = (
    "import os, subprocess, sys, time\n"
    "pid, script = sys.argv[1:3]\n"
    "time.sleep(1)\n"
    "subprocess.run(['taskkill', '/PID', pid, '/T', '/F'], capture_output=True)\n"
    "parts = []\n"
    "if script:\n"
    "    safe = script.replace(chr(39), chr(39) + chr(39))\n"
    "    parts.append(\"$c.Contains('\" + safe + \"')\")\n"
    "parts.append(\"$c.Contains('gui\\\\launch.py')\")\n"
    "parts.append(\"$c.Contains('gui/launch.py')\")\n"
    "ps = (\"Get-CimInstance Win32_Process | Where-Object { $c = $_.CommandLine; \"\n"
    "\"$c -and $_.ProcessId -ne %d -and (\" % os.getpid() + \" -or \".join(parts) +\n"
    "\") } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }\")\n"
    "subprocess.run(['powershell', '-NoProfile', '-Command', ps], capture_output=True, creationflags=0x08000000)\n"
)


def windows_quit_command(daemon_pid: int, script: str = "") -> list[str]:
    """A detached helper that stops Keeper Fill, Work Shortcuts, and the hotstring editor.

    taskkill /T ends the daemon and the window and worker it started. The helper is not part of
    that tree, so it can then stop AutoHotkey and the editor. 0x08000000 hides the PowerShell window.
    """
    return [sys.executable, "-c", _WINDOWS_QUIT, str(daemon_pid), script]


def windows_restart_command(daemon_pid: int, folder: str, ahk: str = "", script: str = "") -> list[str]:
    """A throwaway helper that ends the Keeper Fill daemon, then starts it again.

    With ``ahk`` and ``script`` it restarts AutoHotkey instead, and that script starts the daemon,
    so the hotkeys and the service come back together. The helper is detached, so taskkill /T
    (the daemon's window and worker) does not kill it. 0x08000008 is DETACHED_PROCESS | CREATE_NO_WINDOW.
    """
    return [sys.executable, "-c", _WINDOWS_RESTART, str(daemon_pid), sys.executable, folder, ahk, script]
