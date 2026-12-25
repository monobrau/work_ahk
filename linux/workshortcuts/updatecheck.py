"""Look for new commits, and install them on request.

A git checkout fast-forwards. Fedora and Omarchy run from an installed copy with no ``.git``;
that copy is replaced from a tarball. Nothing here changes a file unless ``apply`` is called.
Git never prompts: no terminal prompt, and Git Credential Manager is told not to open a window
(it would on every check otherwise).

On Omarchy, where ``git`` may be missing and the GitHub CLI is installed, the tarball is
downloaded with ``gh`` instead. When neither ``git`` nor ``gh`` is available, installed
copies use plain HTTPS against GitHub's public API.
"""

from __future__ import annotations

import configparser
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import paths as app_paths
from .paths import REPO_ROOT

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_FETCH_TIMEOUT_S = 90
_PULL_TIMEOUT_S = 120
_HTTPS_USER_AGENT = "WorkShortcuts-Updater"
# apply() refuses any other origin. Tests replace this with the temporary remote.
PINNED_ORIGINS = (
    "https://github.com/monobrau/work_ahk",
    "https://github.com/monobrau/work_ahk.git",
    "git@github.com:monobrau/work_ahk.git",
    "ssh://git@github.com/monobrau/work_ahk.git",
)
# Installed copies track this branch. GitHub's default may still name an old agent
# branch; installers and the updater prefer main so machines stay on active work.
PREFERRED_BRANCH = "main"

# Paths the installed apps load from the local tree. SC remediation scripts under
# NemesIIS/, DotNetUpdate/, most of VulnSoftwareUpdate/, and similar folders are
# fetched from GitHub raw at run time and must not trigger an update offer.
# Maintainers: add a prefix/file here when the running app starts reading it locally.
LOCAL_UPDATE_PATHS = (
    "main.ahk",
    "keeper.ahk",
    "lib/",
    "linux/workshortcuts/",
    "linux/gui/",
    "linux/requirements.txt",
    "linux/requirements-windows.txt",
    "ScToolLauncher/",
    "install-windows.ps1",
    "install-windows.cmd",
    "config.ini.example",
    # Catalog date reminder reads $CatalogUpdated from this script on disk.
    "VulnSoftwareUpdate/Update-VulnSoftware.ps1",
)
# Explicit denylist for paths that sit under an allowlisted prefix but are not
# loaded locally (none today; keep the constant easy to extend).
LOCAL_UPDATE_PATH_DENYLIST = (
    # Example: "ScToolLauncher/README.md",
)

# DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB so the swap
# helper is not killed with the Keeper Fill / AutoHotkey job tree.
_WINDOWS_DETACHED_FLAGS = 0x09000008


class UpdateError(Exception):
    """The message is safe to show the user."""


def is_local_install_path(path: str) -> bool:
    """True when ``path`` (repo-relative, posix) is loaded by the installed apps."""
    name = path.replace("\\", "/").lstrip("./")
    for denied in LOCAL_UPDATE_PATH_DENYLIST:
        rule = denied.replace("\\", "/").lstrip("./")
        if rule.endswith("/"):
            if name.startswith(rule) or name == rule[:-1]:
                return False
        elif name == rule:
            return False
    for allowed in LOCAL_UPDATE_PATHS:
        rule = allowed.replace("\\", "/").lstrip("./")
        if rule.endswith("/"):
            if name.startswith(rule) or name == rule[:-1]:
                return True
        elif name == rule:
            return True
    return False


def affects_local_install(paths: list[str] | tuple[str, ...] | set[str]) -> bool:
    """True when any changed path requires replacing the installed local tree."""
    return any(is_local_install_path(path) for path in paths)


def windows_detached_creationflags() -> int:
    """Flags for a helper that must outlive taskkill of the Keeper Fill tree."""
    return (
        int(getattr(subprocess, "DETACHED_PROCESS", 0x00000008))
        | int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
        | int(getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000))
    )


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


def _git_at(folder: Path, *args: str, timeout: int = 30, binary: bool = False) -> str | bytes:
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GCM_INTERACTIVE"] = "never"
    try:
        done = subprocess.run(
            ["git", "-C", str(folder), *args],
            capture_output=True,
            text=not binary,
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
        detail = [line.strip() for line in (done.stderr or b"").splitlines() if line.strip()] if binary else [
            line.strip() for line in (done.stderr or "").splitlines() if line.strip()
        ]
        text = detail[-1] if detail else f"git {args[0]} failed"
        if binary and isinstance(text, bytes):
            text = text.decode(errors="replace")
        raise UpdateError(str(text)[:200])
    return done.stdout if binary else done.stdout.rstrip()


def _running_as_install() -> bool:
    root = REPO_ROOT.resolve()
    try:
        installed = app_paths.install_root().resolve()
    except OSError:
        return False
    return app_paths.install_record_path().is_file() and root == installed and not (root / ".git").exists()


def _read_install_record() -> dict[str, str]:
    path = app_paths.install_record_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise UpdateError("This install has no record of which version it is.") from exc
    if not isinstance(data, dict) or not all(str(data.get(key) or "") for key in ("sha", "branch", "origin")):
        raise UpdateError("This install's record is incomplete.")
    return {key: str(data[key]) for key in ("sha", "branch", "origin")} | {
        "previous": str(data.get("previous") or ""),
        "last_checked_sha": str(data.get("last_checked_sha") or ""),
    }


def _write_install_record(record: dict[str, str]) -> None:
    path = app_paths.install_record_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")


def preferred_tracking_branch(current: str | None = None) -> str:
    """Branch installed copies track. Always main so agent default-branch names do not stick."""
    _ = current  # callers may pass the checkout branch; installed copies ignore it
    return PREFERRED_BRANCH


def _tracking_branch(record: dict[str, str]) -> str:
    """Branch to fetch for this install. Installed copies always follow main."""
    _ = record
    return PREFERRED_BRANCH


def _clone_bare(origin: str, mirror: Path) -> None:
    try:
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"
        env["GCM_INTERACTIVE"] = "never"
        subprocess.run(
            ["git", "clone", "--bare", origin, str(mirror)],
            capture_output=True,
            text=True,
            timeout=_FETCH_TIMEOUT_S,
            stdin=subprocess.DEVNULL,
            env=env,
            check=True,
            creationflags=_NO_WINDOW,
        )
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        raise UpdateError("Could not download the repository.") from exc


def _mirror(origin: str, branch: str) -> Path:
    """A bare clone used only to fetch and archive. The installed copy has no .git of its own.

    Fetches with a forced refspec so a rewritten upstream history does not wedge the cache
    on ``! [rejected] ... (non-fast-forward)``. If that still fails, the mirror is recreated.
    """
    cache = app_paths.cache_dir()
    cache.mkdir(parents=True, exist_ok=True)
    mirror = cache / "source.git"
    url_file = cache / "source.url"
    if mirror.exists() and url_file.is_file() and url_file.read_text(encoding="utf-8").strip() != origin:
        shutil.rmtree(mirror)
    if not mirror.exists():
        _clone_bare(origin, mirror)
        url_file.write_text(origin + "\n", encoding="utf-8")
    refspec = f"+{branch}:refs/heads/{branch}"
    try:
        _git_at(mirror, "fetch", "origin", refspec, timeout=_FETCH_TIMEOUT_S)
    except UpdateError:
        shutil.rmtree(mirror, ignore_errors=True)
        _clone_bare(origin, mirror)
        url_file.write_text(origin + "\n", encoding="utf-8")
        _git_at(mirror, "fetch", "origin", refspec, timeout=_FETCH_TIMEOUT_S)
    return mirror


def _git_release_status(record: dict[str, str]) -> tuple[UpdateStatus, Path, list[str] | None]:
    branch = _tracking_branch(record)
    mirror = _mirror(record["origin"], branch)
    tip = str(_git_at(mirror, "rev-parse", f"refs/heads/{branch}"))
    if tip == record["sha"]:
        return UpdateStatus(0, 0, tip, ()), mirror, []
    known = subprocess.run(
        ["git", "-C", str(mirror), "cat-file", "-e", f"{record['sha']}^{{commit}}"],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        check=False,
        creationflags=_NO_WINDOW,
    )
    if known.returncode:
        subject = str(_git_at(mirror, "log", "-1", "--format=%s", tip))
        # Unknown base commit: cannot classify paths; offer an update.
        return UpdateStatus(1, 0, tip, (subject,) if subject else ()), mirror, None
    behind = int(str(_git_at(mirror, "rev-list", "--count", f"{record['sha']}..{tip}")) or "0")
    ahead = int(str(_git_at(mirror, "rev-list", "--count", f"{tip}..{record['sha']}")) or "0")
    on_main = subprocess.run(
        ["git", "-C", str(mirror), "merge-base", "--is-ancestor", record["sha"], tip],
        capture_output=True,
        stdin=subprocess.DEVNULL,
        check=False,
        creationflags=_NO_WINDOW,
    )
    # A recorded commit that is not on main is a branch switch or a rewritten tip,
    # not local work. Offer main so the installed copy can move there.
    if on_main.returncode:
        ahead = 0
        behind = max(behind, 1)
        return UpdateStatus(behind, ahead, tip, ()), mirror, None
    subjects = tuple(
        line for line in str(_git_at(mirror, "log", "--format=%s", "-n", "5", f"{record['sha']}..{tip}")).splitlines() if line
    )
    files = [
        line for line in str(_git_at(mirror, "diff", "--name-only", f"{record['sha']}..{tip}")).splitlines() if line
    ]
    return UpdateStatus(behind, ahead, tip, subjects), mirror, files


# GitHub's compare API returns at most 300 file entries; a full list may be longer.
_COMPARE_FILES_CAP = 300


def _changed_files_from_compare(compared: object) -> list[str] | None:
    """Changed paths from a compare payload, or None when the list is missing/truncated."""
    if not isinstance(compared, dict) or "files" not in compared:
        return None
    files = [
        str(item["filename"])
        for item in compared.get("files", [])
        if isinstance(item, dict) and item.get("filename")
    ]
    # At the cap the list may omit a local path; treat as unknown so we still offer.
    if len(files) >= _COMPARE_FILES_CAP:
        return None
    return files


def _gh_release_status(record: dict[str, str]) -> tuple[UpdateStatus, list[str] | None]:
    names = _github_owner_repo(record["origin"])
    if names is None:
        raise UpdateError("This install's origin is not a GitHub repository.")
    owner, repo = names
    branch = _tracking_branch(record)
    commit = _gh_json(_api(owner, repo, "commits", branch))
    if not isinstance(commit, dict) or not commit.get("sha"):
        raise UpdateError("GitHub CLI did not return the upstream commit")
    tip = str(commit["sha"])
    if tip == record["sha"]:
        return UpdateStatus(0, 0, tip, ()), []
    compared = _gh_json(
        f"{_api(owner, repo, 'compare')}/{record['sha']}...{urllib.parse.quote(branch, safe='')}"
    )
    if not isinstance(compared, dict):
        raise UpdateError("GitHub CLI did not return the comparison")
    behind = int(compared.get("ahead_by") or 0)
    ahead = int(compared.get("behind_by") or 0)
    # Diverged history (branch switch or rewritten tip) is not local commits.
    if str(compared.get("status") or "") == "diverged" or (ahead and behind):
        ahead = 0
        behind = max(behind, 1)
        return UpdateStatus(behind, ahead, tip, ()), None
    commits = [item for item in compared.get("commits", []) if isinstance(item, dict)]
    subjects = tuple(
        str(item.get("commit", {}).get("message", "")).splitlines()[0]
        for item in reversed(commits[-5:])
        if str(item.get("commit", {}).get("message", "")).splitlines()
    )
    return UpdateStatus(behind, ahead, tip, subjects), _changed_files_from_compare(compared)


def _https_api_url(owner: str, repo: str, *rest: str) -> str:
    return "https://api.github.com/" + _api(owner, repo, *rest)


def _https_error_message(exc: BaseException) -> str:
    if isinstance(exc, urllib.error.HTTPError):
        body = ""
        try:
            body = exc.read().decode("utf-8", errors="replace")
        except Exception:
            body = ""
        lowered = (body + " " + (exc.reason or "")).lower()
        if exc.code in (403, 429) and ("rate limit" in lowered or "abuse" in lowered or exc.code == 429):
            return "GitHub rate limit reached. Try again later."
        if exc.code == 404:
            return "Could not find that repository on GitHub."
        return f"GitHub returned HTTP {exc.code}."
    if isinstance(exc, urllib.error.URLError):
        detail = str(getattr(exc, "reason", "") or exc).lower()
        if "timed out" in detail or "timeout" in detail:
            return "Could not reach GitHub (timed out)."
        return "Could not reach GitHub (offline or network error)."
    if isinstance(exc, TimeoutError):
        return "Could not reach GitHub (timed out)."
    return "Could not reach GitHub."


def _https_request(url: str, timeout: int, accept: str = "application/vnd.github+json") -> bytes:
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": _HTTPS_USER_AGENT,
            "Accept": accept,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.read()
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateError(_https_error_message(exc)) from exc


def _https_json(url: str, timeout: int = _FETCH_TIMEOUT_S) -> object:
    try:
        return json.loads(_https_request(url, timeout=timeout).decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise UpdateError("GitHub did not return the repository") from exc


def _compare_status_from_payload(
    tip: str, record_sha: str, compared: object
) -> tuple[UpdateStatus, list[str] | None]:
    if tip == record_sha:
        return UpdateStatus(0, 0, tip, ()), []
    if not isinstance(compared, dict):
        raise UpdateError("GitHub did not return the comparison")
    behind = int(compared.get("ahead_by") or 0)
    ahead = int(compared.get("behind_by") or 0)
    # Diverged history (branch switch or rewritten tip) is not local commits.
    if str(compared.get("status") or "") == "diverged" or (ahead and behind):
        ahead = 0
        behind = max(behind, 1)
        return UpdateStatus(behind, ahead, tip, ()), None
    commits = [item for item in compared.get("commits", []) if isinstance(item, dict)]
    subjects = tuple(
        str(item.get("commit", {}).get("message", "")).splitlines()[0]
        for item in reversed(commits[-5:])
        if str(item.get("commit", {}).get("message", "")).splitlines()
    )
    return UpdateStatus(behind, ahead, tip, subjects), _changed_files_from_compare(compared)


def _https_release_status(record: dict[str, str]) -> tuple[UpdateStatus, list[str] | None]:
    names = _github_owner_repo(record["origin"])
    if names is None:
        raise UpdateError("This install's origin is not a GitHub repository.")
    owner, repo = names
    branch = _tracking_branch(record)
    commit = _https_json(_https_api_url(owner, repo, "commits", branch))
    if not isinstance(commit, dict) or not commit.get("sha"):
        raise UpdateError("GitHub did not return the upstream commit")
    tip = str(commit["sha"])
    if tip == record["sha"]:
        return UpdateStatus(0, 0, tip, ()), []
    compared = _https_json(
        f"{_https_api_url(owner, repo, 'compare')}/{record['sha']}...{urllib.parse.quote(branch, safe='')}"
    )
    return _compare_status_from_payload(tip, record["sha"], compared)


def _https_tarball(owner: str, repo: str, tip: str) -> bytes:
    blob = _https_request(
        _https_api_url(owner, repo, "tarball", tip),
        timeout=_PULL_TIMEOUT_S,
        accept="application/octet-stream",
    )
    if not blob:
        raise UpdateError("GitHub did not return the archive")
    return blob


def _silence_non_local_update(
    status: UpdateStatus, record: dict[str, str], files: list[str] | None
) -> UpdateStatus:
    """Record tip as seen when ahead only on remote-fetched scripts; keep installed sha."""
    if not status.behind or status.ahead:
        return status
    if files is None:
        return status
    if affects_local_install(files):
        return status
    if record.get("last_checked_sha") == status.head:
        return UpdateStatus(0, 0, status.head, ())
    _write_install_record(
        {
            **record,
            "branch": _tracking_branch(record),
            "last_checked_sha": status.head,
        }
    )
    _update_log(
        f"silently noted tip {status.head[:12]} (no local paths changed; install sha stays {record['sha'][:12]})"
    )
    return UpdateStatus(0, 0, status.head, ())


def _release_status(record: dict[str, str]) -> tuple[UpdateStatus, Path | None, list[str] | None]:
    """Status for an installed copy: git mirror when available, else gh, else plain HTTPS."""
    if shutil.which("git"):
        status, mirror, files = _git_release_status(record)
        return status, mirror, files
    if _gh_executable():
        status, files = _gh_release_status(record)
        return status, None, files
    status, files = _https_release_status(record)
    return status, None, files


def extract_release(blob: bytes, dest: Path) -> None:
    """Unpack a GitHub tarball or a git archive into an empty directory.

    GitHub wraps the files in one top directory. ``git archive`` does not.
    Modes are kept, so the service scripts stay executable.
    """
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tar:
        try:
            tar.extractall(dest, filter="data")
        except TypeError:
            tar.extractall(dest)
    children = list(dest.iterdir())
    if len(children) == 1 and children[0].is_dir():
        wrapper = children[0]
        for child in list(wrapper.iterdir()):
            child.rename(dest / child.name)
        wrapper.rmdir()


def _file_map(root: Path) -> dict[str, bytes]:
    found: dict[str, bytes] = {}
    if not root.is_dir():
        return found
    for path in root.rglob("*"):
        if not path.is_file() or ".git" in path.parts:
            continue
        rel = path.relative_to(root).as_posix()
        try:
            found[rel] = path.read_bytes()
        except OSError:
            continue
    return found


def _changed_names(before: dict[str, bytes], after: dict[str, bytes]) -> list[str]:
    names = set(before) | set(after)
    return sorted(name for name in names if before.get(name) != after.get(name))


def _rename_with_retry(src: Path, dest: Path, *, attempts: int = 6, delay_s: float = 0.4) -> None:
    """Rename with short retries. Windows keeps a folder busy until every holder exits."""
    last: OSError | None = None
    for attempt in range(max(1, attempts)):
        try:
            src.rename(dest)
            return
        except OSError as exc:
            last = exc
            if attempt + 1 >= attempts:
                break
            time.sleep(delay_s)
    assert last is not None
    raise last


def _update_log(message: str) -> None:
    """Append a line to keeper.log beside install.json (best-effort)."""
    try:
        path = app_paths.install_record_path().parent / "keeper.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"{stamp} INFO updatecheck: {message}\n")
    except OSError:
        pass


def _copy_tree_excluding_pycache(src: Path, dest: Path) -> None:
    ignore = shutil.ignore_patterns("__pycache__")
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest, ignore=ignore)


def _mirror_into(src: Path, dest: Path) -> None:
    """Make ``dest`` match ``src``, excluding ``__pycache__``. Prefer robocopy on Windows."""
    dest.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        try:
            done = subprocess.run(
                [
                    "robocopy",
                    str(src),
                    str(dest),
                    "/MIR",
                    "/XD",
                    "__pycache__",
                    "/NFL",
                    "/NDL",
                    "/NJH",
                    "/NJS",
                    "/nc",
                    "/ns",
                    "/np",
                ],
                capture_output=True,
                creationflags=_NO_WINDOW,
            )
            # robocopy uses 0-7 for success (bits for copied/extra/mismatched files).
            if done.returncode < 8:
                return
            _update_log(f"robocopy exit {done.returncode}; falling back to Python mirror")
        except OSError as exc:
            _update_log(f"robocopy unavailable ({exc}); using Python mirror")
    src_files = {
        path.relative_to(src).as_posix()
        for path in src.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }
    if dest.exists():
        for path in list(dest.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(dest).as_posix()
            if "__pycache__" in path.parts or rel not in src_files:
                path.unlink(missing_ok=True)
        for path in sorted((p for p in dest.rglob("*") if p.is_dir()), reverse=True):
            if path.name == "__pycache__" or not any(path.iterdir()):
                try:
                    path.rmdir()
                except OSError:
                    pass
    for path in src.rglob("*"):
        if "__pycache__" in path.parts:
            continue
        target = dest / path.relative_to(src)
        if path.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        elif path.is_file():
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(path, target)


def _swap_release_by_mirror(current: Path, staging: Path, previous: Path, changed: list[str]) -> list[str]:
    """Backup ``current`` to ``previous`` when needed, then mirror ``staging`` into ``current``."""
    _update_log(f"rename swap failed; mirroring {staging} -> {current}")
    if current.exists() and not previous.exists():
        _copy_tree_excluding_pycache(current, previous)
    _mirror_into(staging, current)
    shutil.rmtree(staging, ignore_errors=True)
    return changed


def swap_release(current: Path, staging: Path) -> list[str]:
    """Replace the installed tree. The previous tree is kept one directory aside for undo.

    Prefer rename; when Windows denies rename (Explorer/Defender/editor handle), fall back to
    backing up ``current`` and mirroring ``staging`` into it (robocopy /MIR when available).
    """
    previous = current.with_name(current.name + ".prev")
    if previous.exists():
        shutil.rmtree(previous)
    changed = _changed_names(_file_map(current), _file_map(staging))
    if not current.exists():
        try:
            _rename_with_retry(staging, current)
        except OSError:
            current.mkdir(parents=True, exist_ok=True)
            return _swap_release_by_mirror(current, staging, previous, changed)
        return changed
    try:
        _rename_with_retry(current, previous)
    except OSError:
        return _swap_release_by_mirror(current, staging, previous, changed)
    try:
        _rename_with_retry(staging, current)
    except Exception:
        try:
            _rename_with_retry(previous, current)
        except OSError:
            _update_log("could not restore previous after failed staging rename; trying mirror")
            return _swap_release_by_mirror(current if current.exists() else previous, staging, previous, changed)
        raise
    return changed


def _release_archive(record: dict[str, str], tip: str, mirror: Path | None) -> bytes:
    if mirror is not None:
        blob = _git_at(mirror, "archive", "--format=tar.gz", tip, binary=True, timeout=_PULL_TIMEOUT_S)
        if isinstance(blob, bytes) and blob:
            return blob
        raise UpdateError("Git did not return the archive")
    names = _github_owner_repo(record["origin"])
    if names is None:
        raise UpdateError("This install's origin is not a GitHub repository.")
    if _gh_executable():
        blob = _gh("api", "--silent", _api(names[0], names[1], "tarball", tip), binary=True, timeout=_PULL_TIMEOUT_S)
        if not isinstance(blob, bytes) or not blob:
            raise UpdateError("GitHub CLI did not return the archive")
        return blob
    return _https_tarball(names[0], names[1], tip)


def _require_install_origin(record: dict[str, str]) -> None:
    if not _origin_allowed(record["origin"]):
        raise UpdateError("This install's origin is not the Work Shortcuts repository. The update was not applied.")


def _release_check() -> UpdateStatus:
    record = _read_install_record()
    _require_install_origin(record)
    branch = _tracking_branch(record)
    status, _mirror_path, files = _release_status(record)
    status = _silence_non_local_update(status, record, files)
    record = _read_install_record()
    if record.get("branch") != branch:
        _write_install_record({**record, "branch": branch})
    return status


def _pending_path() -> Path:
    return app_paths.install_record_path().with_name("update-pending.json")


def pending_release() -> bool:
    """True when a Windows update is downloaded and waiting for the apps to exit."""
    return _pending_path().is_file()


def pending_staging_ready() -> bool:
    """True when update-pending.json points at a complete staged tree."""
    path = _pending_path()
    if not path.is_file():
        return False
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    staging = Path(str(data.get("staging") or ""))
    return staging.is_dir() and (staging / "linux" / "workshortcuts").is_dir()


def _defer_swap() -> bool:
    """Windows will not rename a folder while a program is running from it."""
    return sys.platform == "win32"


def _write_pending(staging: Path, sha: str) -> None:
    _pending_path().write_text(
        json.dumps({"sha": sha, "current": str(REPO_ROOT), "staging": str(staging)}) + "\n",
        encoding="utf-8",
    )


def _complete_pending_swap() -> None:
    path = _pending_path()
    data = json.loads(path.read_text(encoding="utf-8"))
    current = Path(data["current"])
    staging = Path(data["staging"])
    _update_log(f"completing pending swap {staging} -> {current} (sha {data.get('sha')})")
    swap_release(current, staging)
    record = _read_install_record()
    _write_install_record({
        **record,
        "sha": str(data["sha"]),
        "previous": record["sha"],
        "branch": _tracking_branch(record),
        "last_checked_sha": str(data["sha"]),
    })
    path.unlink(missing_ok=True)
    if staging.exists() and staging.resolve() != current.resolve():
        shutil.rmtree(staging, ignore_errors=True)
    _update_log(f"pending swap complete; install sha={data.get('sha')}")


def resume_pending_release() -> bool:
    """Finish a deferred swap when staging is complete. Returns True when swapped."""
    if not pending_staging_ready():
        return False
    try:
        _complete_pending_swap()
        return True
    except Exception as exc:
        _update_log(f"resume pending swap failed: {exc}")
        _write_update_error(exc)
        return False


def _discard_pending() -> None:
    path = _pending_path()
    if not path.is_file():
        return
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        staging = Path(str(data.get("staging") or ""))
    except (OSError, json.JSONDecodeError):
        staging = None
    if staging is not None and staging.is_dir() and staging != REPO_ROOT:
        shutil.rmtree(staging, ignore_errors=True)
    path.unlink(missing_ok=True)


def _release_apply() -> list[str]:
    record = _read_install_record()
    _require_install_origin(record)
    branch = _tracking_branch(record)
    status, mirror, files = _release_status(record)
    status = _silence_non_local_update(status, record, files)
    record = _read_install_record()
    if status.ahead and not status.behind:
        raise UpdateError("Could not update: this copy has commits the remote lacks.")
    if not status.behind:
        if record.get("branch") != branch:
            _write_install_record({**record, "branch": branch})
        return []
    _discard_pending()
    staging = REPO_ROOT.with_name(REPO_ROOT.name + ".next")
    if staging.exists():
        shutil.rmtree(staging)
    try:
        extract_release(_release_archive(record, status.head, mirror), staging)
        if not (staging / "linux" / "workshortcuts").is_dir():
            raise UpdateError("The downloaded copy is not Work Shortcuts.")
        if _defer_swap():
            changed = _changed_names(_file_map(REPO_ROOT), _file_map(staging))
            _write_pending(staging, status.head)
            _update_log(f"staged update {status.head[:12]} at {staging}; waiting for swap helper")
            # Branch is corrected when the pending swap finishes.
            if record.get("branch") != branch:
                _write_install_record({**record, "branch": branch})
            return changed
        changed = swap_release(REPO_ROOT, staging)
    except Exception:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        raise
    _write_install_record({
        **record,
        "sha": status.head,
        "previous": record["sha"],
        "branch": branch,
        "last_checked_sha": status.head,
    })
    return changed


def _release_rollback() -> None:
    if pending_release():
        _discard_pending()
        return
    record = _read_install_record()
    previous = REPO_ROOT.with_name(REPO_ROOT.name + ".prev")
    if not previous.is_dir() or not record.get("previous"):
        raise UpdateError("There is no update to undo.")
    current_saved = REPO_ROOT.with_name(REPO_ROOT.name + ".failed")
    if current_saved.exists():
        shutil.rmtree(current_saved)
    REPO_ROOT.rename(current_saved)
    previous.rename(REPO_ROOT)
    shutil.rmtree(current_saved, ignore_errors=True)
    _write_install_record({**record, "sha": record["previous"], "previous": ""})


def available() -> bool:
    """True when this copy can look for a newer version."""
    if _running_as_install():
        return True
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
    if _running_as_install():
        return _release_check()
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
    if _running_as_install():
        _release_rollback()
        return
    path = _rollback_path()
    try:
        ref = path.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise UpdateError("There is no update to undo.") from exc
    if not ref:
        raise UpdateError("There is no update to undo.")
    _git("reset", "--hard", ref)


def _checkout_blocked_by_local_changes(dirty: list[str]) -> UpdateError:
    shown = ", ".join(dirty[:3]) + (f" and {len(dirty) - 3} more" if len(dirty) > 3 else "")
    base = f"Local changes are in the way ({shown}). Commit or stash them, then update."
    try:
        has_install = app_paths.install_record_path().is_file() and app_paths.install_root().is_dir()
    except OSError:
        has_install = False
    if has_install and not _running_as_install():
        if sys.platform == "win32":
            how = "Run install-windows.cmd from the repo so Startup shortcuts use the installed copy, then update from there."
        else:
            how = "Run the Linux installer (install-fedora.sh or install-omarchy.sh) so the app uses the installed copy, then update from there."
        return UpdateError(f"{base} You are running from a git checkout; the installed copy is outside it. {how}")
    if sys.platform == "win32":
        how = "Or run install-windows.cmd so Keeper Fill runs from an installed copy outside this checkout."
    else:
        how = "Or run install-fedora.sh / install-omarchy.sh so the app runs from an installed copy outside this checkout."
    return UpdateError(f"{base} {how}")


def apply() -> list[str]:
    """Install the newest version. Returns the files that changed. Raises UpdateError."""
    if _running_as_install():
        return _release_apply()
    if not shutil.which("git"):
        return _omarchy_gh_apply()
    _check_origin()
    hooks = _hook_names()
    if hooks:
        shown = ", ".join(hooks[:3])
        raise UpdateError(f"Git hooks are installed ({shown}). Remove them, then update.")
    dirty = [line[3:] for line in _git("status", "--porcelain", "--untracked-files=no").splitlines()]
    if dirty:
        raise _checkout_blocked_by_local_changes(dirty)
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
    "flags = 0x09000008\n"  # DETACHED_PROCESS | CREATE_NO_WINDOW | CREATE_BREAKAWAY_FROM_JOB
    "time.sleep(1)\n"
    # No /T: the helper must not kill its own process tree if breakaway failed.
    "subprocess.run(['taskkill', '/PID', pid, '/F'], capture_output=True)\n"
    "time.sleep(2)\n"
    "if ahk and script:\n"
    "    subprocess.Popen([ahk, '/restart', script], creationflags=flags)\n"
    "else:\n"
    "    subprocess.Popen([python, '-m', 'workshortcuts.keeper_win'], cwd=folder, creationflags=flags)\n"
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
    # No /T: kill the daemon PID only, then matching holders, excluding this helper.
    "subprocess.run(['taskkill', '/PID', pid, '/F'], capture_output=True)\n"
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

    Kills the daemon PID without /T, then stops matching AutoHotkey / editor processes while
    sparing this helper. Spawn with windows_detached_creationflags() so a job object cannot
    reclaim the helper. 0x08000000 hides the PowerShell window.
    """
    return [sys.executable, "-c", _WINDOWS_QUIT, str(daemon_pid), script]


_WINDOWS_FINISH = (
    "import sys\n"
    "linux_root, error_path = sys.argv[5], sys.argv[6]\n"
    "sys.path.insert(0, linux_root)\n"
    "try:\n"
    "    from workshortcuts.updatecheck import finish_windows_release\n"
    "    finish_windows_release(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])\n"
    "except Exception as exc:\n"
    "    try:\n"
    "        open(error_path, 'w', encoding='utf-8').write(str(exc))\n"
    "    except OSError:\n"
    "        pass\n"
)


def windows_finish_command(
    daemon_pid: int,
    linux_root: str,
    ahk: str,
    keeper_script: str,
    main_script: str,
) -> list[str]:
    """Detached helper that imports finish_windows_release without relying on PYTHONPATH or cwd.

    argv carries an absolute ``linux_root`` so the import works after ``os.chdir(TEMP)``, and an
    absolute ``update-error.txt`` path so import failures are still logged beside install.json.
    """
    error_path = str(_pending_path().with_name("update-error.txt"))
    return [
        sys.executable,
        "-c",
        _WINDOWS_FINISH,
        str(daemon_pid),
        ahk,
        keeper_script,
        main_script,
        linux_root,
        error_path,
    ]


def _write_update_error(exc: BaseException) -> None:
    try:
        _pending_path().with_name("update-error.txt").write_text(str(exc), encoding="utf-8")
    except OSError:
        pass


def _windows_command_lines(*, exclude_pids: set[int] | frozenset[int] | None = None) -> list[str]:
    """Command lines for processes. Empty when not on Windows or the query fails.

    ``exclude_pids`` skips those ProcessIds (the finish helper must ignore itself when its
    argv mentions keeper.ahk / main.ahk).
    """
    if sys.platform != "win32":
        return []
    skip = exclude_pids or set()
    if skip:
        skip_list = ",".join(str(pid) for pid in sorted(skip))
        ps = (
            f"$skip = @({skip_list}); "
            "Get-CimInstance Win32_Process | "
            "Where-Object { $skip -notcontains $_.ProcessId } | "
            "ForEach-Object { $_.CommandLine }"
        )
    else:
        ps = "Get-CimInstance Win32_Process | ForEach-Object { $_.CommandLine }"
    try:
        done = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=30,
            creationflags=_NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if done.returncode != 0:
        return []
    return [line for line in done.stdout.splitlines() if line.strip()]


def _command_line_contains(
    needle: str,
    lines: list[str] | None = None,
    *,
    exclude_pids: set[int] | frozenset[int] | None = None,
) -> bool:
    """True when any process command line mentions ``needle`` (slash-insensitive)."""
    if not needle:
        return False
    wanted = needle.replace("/", "\\").casefold()
    for line in lines if lines is not None else _windows_command_lines(exclude_pids=exclude_pids):
        if wanted in (line or "").replace("/", "\\").casefold():
            return True
    return False


def _install_holder_needles(install_root: Path, *extra_scripts: str) -> list[str]:
    """Paths that keep the install folder busy on Windows when those processes are running."""
    needles = [
        str(install_root / "keeper.ahk"),
        str(install_root / "main.ahk"),
        str(install_root / "ScToolLauncher" / "ScToolLauncher.ahk"),
        str(install_root / "gui" / "launch.py"),
        "gui\\launch.py",
        "gui/launch.py",
    ]
    needles.extend(script for script in extra_scripts if script)
    # Preserve order while dropping duplicates so PowerShell stays short.
    seen: set[str] = set()
    unique: list[str] = []
    for needle in needles:
        key = needle.replace("/", "\\").casefold()
        if key in seen:
            continue
        seen.add(key)
        unique.append(needle)
    return unique


def _stop_ahk_scripts(*scripts: str) -> None:
    _stop_processes_matching(*scripts)


def _stop_processes_matching(*needles: str) -> None:
    """End every process whose command line mentions one of ``needles``, except this helper."""
    wanted = [script for script in needles if script]
    if not wanted:
        return
    clauses = []
    for script in wanted:
        safe = script.replace("'", "''")
        clauses.append(f"$c.Contains('{safe}')")
    ps = (
        "Get-CimInstance Win32_Process | Where-Object { $c = $_.CommandLine; "
        f"$c -and $_.ProcessId -ne {os.getpid()} -and (" + " -or ".join(clauses) + ") } | "
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
    )
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps],
        capture_output=True,
        creationflags=_NO_WINDOW,
    )


def _stop_install_holders(install_root: Path, *extra_scripts: str) -> None:
    """Stop keeper, main, ScToolLauncher, the hotstring editor, and any extra script paths."""
    _stop_processes_matching(*_install_holder_needles(install_root, *extra_scripts))


def _taskkill_pid(pid: str) -> None:
    """End one process by PID without /T so this helper is never killed with that tree."""
    if not pid:
        return
    subprocess.run(
        ["taskkill", "/PID", pid, "/F"],
        capture_output=True,
        creationflags=_NO_WINDOW,
    )


def _wait_install_holders_gone(
    install_root: Path, *extra_scripts: str, timeout_s: float = 20.0, poll_s: float = 0.4
) -> None:
    """Wait until install-folder holders exit (best-effort) before renaming the tree.

    Excludes this process: the finish helper argv names keeper.ahk / main.ahk.
    """
    needles = _install_holder_needles(install_root, *extra_scripts)
    self_pids = frozenset({os.getpid()})
    deadline = time.monotonic() + max(0.0, timeout_s)
    while time.monotonic() < deadline:
        lines = _windows_command_lines(exclude_pids=self_pids)
        if not any(_command_line_contains(needle, lines) for needle in needles):
            return
        time.sleep(poll_s)
    _update_log("timed out waiting for install holders to exit; continuing with swap attempt")


def _sc_tool_launcher_enabled() -> bool:
    try:
        from .launcher_toggle import is_launcher_enabled

        return is_launcher_enabled()
    except Exception:
        return True


def _restart_sc_tool_launcher(ahk: str, install_root: Path) -> None:
    """Start ScToolLauncher.ahk in the tray when it was running before the swap and is still enabled."""
    if not ahk or not _sc_tool_launcher_enabled():
        return
    script = install_root / "ScToolLauncher" / "ScToolLauncher.ahk"
    if not script.is_file():
        return
    flags = windows_detached_creationflags()
    subprocess.Popen(
        [ahk, str(script)],
        cwd=str(install_root),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
    )


def finish_windows_release(pid: str, ahk: str, keeper_script: str, main_script: str) -> None:
    """Leave the install folder, stop every holder, swap in the download, then start the apps again.

    Must keep working after ``os.chdir(TEMP)`` and without PYTHONPATH: the detached helper inserts
    an absolute ``linux/`` path into ``sys.path`` before importing this function. Any failure is
    written to update-error.txt beside install.json and left in keeper.log; the old app folder is
    left intact so the next start can resume a complete staging tree.
    """
    swapped = False
    try:
        os.chdir(os.environ.get("TEMP") or str(Path.home()))
        _update_log("finish_windows_release starting")
        time.sleep(1)
        install_root = Path(keeper_script).resolve().parent if keeper_script else REPO_ROOT
        sc_script = str(install_root / "ScToolLauncher" / "ScToolLauncher.ahk")
        sc_was_running = _command_line_contains(sc_script)
        if pid:
            _update_log(f"stopping daemon pid {pid} without /T")
            _taskkill_pid(pid)
        _update_log("stopping install holders")
        _stop_install_holders(install_root, keeper_script, main_script)
        _wait_install_holders_gone(install_root, keeper_script, main_script)
        time.sleep(1)
        try:
            if pending_staging_ready():
                _complete_pending_swap()
                swapped = True
            elif pending_release():
                raise UpdateError("update-pending.json exists but app.next is incomplete")
            else:
                _update_log("no pending swap to complete")
        except Exception as exc:
            _write_update_error(exc)
            _update_log(f"swap failed; leaving old app intact: {exc}")
        flags = windows_detached_creationflags()
        if ahk and keeper_script:
            subprocess.Popen([ahk, "/restart", keeper_script], creationflags=flags)
        elif keeper_script:
            folder = str(Path(keeper_script).resolve().parent / "linux")
            subprocess.Popen(
                [sys.executable, "-m", "workshortcuts.keeper_win"],
                cwd=folder,
                creationflags=flags,
            )
        if ahk and main_script and main_script != keeper_script:
            subprocess.Popen([ahk, "/restart", main_script], creationflags=flags)
        if sc_was_running:
            _restart_sc_tool_launcher(ahk, install_root)
        _update_log("finish_windows_release done" + (" (swapped)" if swapped else " (no swap)"))
    except Exception as exc:
        _write_update_error(exc)
        _update_log(f"finish_windows_release error: {exc}")


def maybe_relaunch_pending_swap() -> bool:
    """On Windows, when a complete staging tree is waiting, start the finish helper and return True.

    The caller should exit so the helper can stop holders and finish the rename/mirror swap.
    """
    if sys.platform != "win32" or not pending_staging_ready():
        return False
    try:
        ahk, main_script = windows_shortcuts()
        keeper_script = str(REPO_ROOT / "keeper.ahk")
        from .paths import LINUX_ROOT

        parent = os.getppid() if hasattr(os, "getppid") else 0
        command = windows_finish_command(parent, str(LINUX_ROOT), ahk, keeper_script, main_script)
        subprocess.Popen(
            command,
            cwd=os.environ.get("TEMP") or None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=windows_detached_creationflags(),
        )
        _update_log("re-launched finish helper for pending swap on startup")
        return True
    except Exception as exc:
        _update_log(f"could not relaunch pending swap helper: {exc}")
        return False


def windows_restart_command(daemon_pid: int, folder: str, ahk: str = "", script: str = "") -> list[str]:
    """A throwaway helper that ends the Keeper Fill daemon, then starts it again.

    With ``ahk`` and ``script`` it restarts AutoHotkey instead, and that script starts the daemon,
    so the hotkeys and the service come back together. Spawn with windows_detached_creationflags()
    so the helper is not part of the daemon job tree. Kill uses taskkill without /T.
    """
    return [sys.executable, "-c", _WINDOWS_RESTART, str(daemon_pid), sys.executable, folder, ahk, script]
