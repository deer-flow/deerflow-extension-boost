"""Evidence-backed verification runner, host-sandbox observer, and git diff-scope checker.

Design principles:
1. Host-authorized execution boundary: `boost_run_verification` NEVER executes
   arbitrary caller-supplied commands on the deployment host. Automated evidence
   comes either from:
   - Host-sandbox tool observation (`evidence_source="host-observed"` via
     `TOOL_VISIBLE` middleware wrapping DeerFlow's per-user/per-thread sandbox), OR
   - Operator-pinned `verification_profiles` / an injected `VerificationRunner`
     (`evidence_source="executed"`, fixed argv, scrubbed env, isolated process tree).
2. Process-tree lifecycle safety: subprocess execution uses an isolated process group
   and terminates/reaps all descendants on timeout or cancellation (`cancel_event`).
3. Diff-scope integrity: `collect_git_changed_files` captures `head_commit` and a
   `snapshot_sha256` over working-tree status so completion can detect post-check
   mutations, and `evaluate_diff_scope` rejects unbounded wildcard patterns.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import signal
import subprocess
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Protocol

from deerflow_extension_boost.sanitize import matches_allowed_write_path, normalize_repo_path, redact_secrets

_DISALLOWED_UNQUOTED_CHARS = frozenset({";", "|", "&", ">", "<", "\n", "\r", "`"})
_SENSITIVE_ENV_TOKENS = (
    "API_KEY",
    "APIKEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH_HEADER",
)
_WILDCARD_ONLY_RE = re.compile(r"^[*/?.]+$")

# Patterns used to detect explicit failure/exit markers in host sandbox tool outputs.
_EXIT_CODE_RE = re.compile(
    r'(?:\b(?:exit(?:ed)?(?:\s+with)?\s+code|returncode)\s*[:=]?\s*(-?\d+)\b|"exit_code"\s*:\s*(-?\d+)|"returncode"\s*:\s*(-?\d+))',
    re.IGNORECASE,
)
_INFO_PROBE_FLAGS_EXACT = frozenset({"-V", "-h", "-?"})
_INFO_PROBE_FLAGS_LOWER = frozenset(
    {
        "--version",
        "--help",
        "--collect-only",
        "--co",
        "--fixtures",
        "--markers",
        "--show-config",
        "--setup-only",
        "--setup-plan",
        "--list-tests",
        "--no-run",
    }
)
_INFO_PROBE_SUBCOMMANDS = frozenset({"version", "help", "rule", "linter"})

ObservedVerificationKind = Literal["test", "typecheck", "lint", "build"]


class VerificationCommandError(ValueError):
    """Raised when a verification command or profile cannot be safely executed."""


class VerificationCancelledError(RuntimeError):
    """Raised when an in-flight verification execution is cancelled by the caller."""


class VerificationRunner(Protocol):
    """Injectable host-authorized verification runner (e.g., per-user sandbox adapter)."""

    def run(
        self,
        *,
        owner: str,
        thread_id: str,
        profile_name: str,
        argv: Sequence[str],
        cwd: Path | None,
        timeout_seconds: float,
        cancel_event: threading.Event | None = None,
    ) -> VerificationEvidence: ...


@dataclass(frozen=True, slots=True)
class VerificationEvidence:
    """Real execution evidence captured from running a verification check."""

    command: str
    argv: tuple[str, ...]
    exit_code: int
    duration_ms: int
    timed_out: bool
    stdout_excerpt: str
    stderr_excerpt: str
    output_sha256: str
    cwd: str
    executed_at: str

    @property
    def passed(self) -> bool:
        return (not self.timed_out) and self.exit_code == 0

    def format_summary(self, max_length: int = 1600) -> str:
        status_word = "timed out" if self.timed_out else f"exit_code={self.exit_code}"
        header = f"Executed `{self.command}` ({status_word}, {self.duration_ms}ms, sha256={self.output_sha256[:12]})"
        details: list[str] = [header]
        if self.stdout_excerpt:
            details.append(f"stdout: {self.stdout_excerpt}")
        if self.stderr_excerpt:
            details.append(f"stderr: {self.stderr_excerpt}")
        combined = " | ".join(details)
        if len(combined) <= max_length:
            return combined
        suffix = "... [truncated]"
        return f"{combined[: max(0, max_length - len(suffix))].rstrip()}{suffix}"


@dataclass(frozen=True, slots=True)
class DiffScopeSnapshot:
    """Actual changed files and snapshot digest collected from the workspace git repository."""

    cwd: str
    is_git_repo: bool
    files: tuple[str, ...]
    head_commit: str | None = None
    snapshot_sha256: str = ""
    error: str | None = None


@dataclass(frozen=True, slots=True)
class DiffScopeReport:
    """Comparison of actual changed files against declared touched_areas."""

    checked_files: tuple[str, ...]
    in_scope: tuple[str, ...]
    allowlisted: tuple[str, ...]
    unexpected_files: tuple[str, ...]
    ignored_catchall_areas: tuple[str, ...]

    @property
    def matched(self) -> bool:
        return len(self.unexpected_files) == 0


def infer_verification_kind(command: str | None) -> ObservedVerificationKind | None:
    """Infer automated verification kind for a single host-sandbox verification command.

    Rejects compound shell chains (e.g. `pytest || true`) and informational/no-run probes
    (e.g. `pytest --version`, `--collect-only`, `--help`, `cargo test --no-run`) so they
    cannot satisfy `require_verified_execution` without running real checks.
    """
    if not isinstance(command, str) or not command.strip():
        return None
    raw = command.strip()
    try:
        _reject_shell_metacharacters(raw)
        tokens = _tokenize_command(raw)
    except VerificationCommandError:
        return None
    if not tokens:
        return None

    idx = 0
    while idx < len(tokens) and "=" in tokens[idx] and not tokens[idx].startswith("-"):
        idx += 1
    if idx >= len(tokens):
        return None

    exe = _basename_executable(tokens[idx])
    rest = tokens[idx + 1 :]

    if exe == "uv" and rest and rest[0] == "run":
        sub_idx = 1
        while sub_idx < len(rest) and rest[sub_idx].startswith("-"):
            flag = rest[sub_idx]
            sub_idx += 1
            if flag in ("--project", "--directory", "--python", "-p", "--with") and sub_idx < len(rest):
                sub_idx += 1
        if sub_idx < len(rest):
            exe = _basename_executable(rest[sub_idx])
            rest = rest[sub_idx + 1 :]

    if _has_info_probe_args(rest):
        return None

    if exe in ("python", "python3", "py") and len(rest) >= 2 and rest[0] == "-m":
        mod = rest[1].lower()
        mod_rest = rest[2:]
        if _has_info_probe_args(mod_rest):
            return None
        if mod in ("pytest", "unittest"):
            return "test"
        if mod in ("mypy", "pyright"):
            return "typecheck"
        if mod == "ruff":
            if not mod_rest or mod_rest[0].lower() in _INFO_PROBE_SUBCOMMANDS:
                return None
            return "lint"
        if mod in ("flake8", "pylint"):
            return "lint"
        if mod == "build":
            return "build"
        return None

    if exe in ("pytest", "py.test", "vitest", "jest", "mocha"):
        return "test"
    if exe in ("mypy", "pyright", "tsc"):
        return "typecheck"
    if exe == "ruff":
        if not rest or rest[0].lower() in _INFO_PROBE_SUBCOMMANDS:
            return None
        return "lint"
    if exe in ("flake8", "pylint", "eslint", "biome"):
        return "lint"
    if exe in ("npm", "pnpm", "yarn") and rest:
        sub = rest[0].lower()
        if sub == "run" and len(rest) >= 2:
            sub = rest[1].lower()
        if sub in ("test", "unit", "e2e"):
            return "test"
        if sub in ("typecheck", "tsc", "types"):
            return "typecheck"
        if sub in ("lint", "check"):
            return "lint"
        if sub == "build":
            return "build"
        return None
    if exe == "cargo" and rest:
        sub = rest[0].lower()
        if sub == "test":
            return "test"
        if sub == "check":
            return "typecheck"
        if sub in ("clippy", "fmt"):
            return "lint"
        if sub == "build":
            return "build"
        return None
    if exe == "go" and rest:
        sub = rest[0].lower()
        if sub == "test":
            return "test"
        if sub == "vet":
            return "lint"
        if sub == "build":
            return "build"
        return None
    return None


def _has_info_probe_args(args: Sequence[str]) -> bool:
    for tok in args:
        if tok == "--":
            break
        if tok in _INFO_PROBE_FLAGS_EXACT:
            return True
        low = tok.lower()
        if low in _INFO_PROBE_FLAGS_LOWER or any(low.startswith(f"{f}=") for f in _INFO_PROBE_FLAGS_LOWER):
            return True
    return False


def extract_observed_tool_outcome(result: object) -> tuple[bool | None, int | None, str]:
    """Inspect a DeerFlow ToolMessage / host tool return value fail-closed.

    Returns `(passed, parsed_exit_code, redacted_excerpt)`.
    `passed` is `None` when successful execution cannot be reliably established
    (for example, plain string output with no exit metadata), so callers never
    invent a synthetic `exit_code=0` pass.
    """
    status_attr = getattr(result, "status", None)
    content = getattr(result, "content", result)
    if isinstance(content, list):
        text = " ".join(str(part) for part in content)
    elif content is None:
        text = ""
    else:
        text = str(content)

    redacted = redact_secrets(text)
    excerpt = _tail_excerpt(redacted, 800)

    parsed_exit: int | None = None
    json_status_failed = False
    json_status_passed = False

    trimmed = redacted.strip()
    if trimmed.startswith("{") and trimmed.endswith("}"):
        try:
            obj = json.loads(trimmed)
        except json.JSONDecodeError:
            obj = None
        if isinstance(obj, dict):
            for key in ("exit_code", "returncode", "exitCode", "return_code"):
                val = obj.get(key)
                if type(val) is int:
                    parsed_exit = val
                    break
            if obj.get("ok") is False or obj.get("success") is False:
                json_status_failed = True
            raw_st = obj.get("status")
            if isinstance(raw_st, str):
                st_low = raw_st.strip().lower()
                if st_low in ("error", "failed", "failure", "timeout"):
                    json_status_failed = True
                elif st_low in ("ok", "passed", "success"):
                    json_status_passed = True

    if parsed_exit is None:
        match = _EXIT_CODE_RE.search(redacted)
        if match:
            raw_code = next((g for g in match.groups() if g is not None), None)
            if raw_code is not None:
                try:
                    parsed_exit = int(raw_code)
                except ValueError:
                    parsed_exit = None

    if status_attr == "error" or json_status_failed:
        return False, parsed_exit if parsed_exit not in (None, 0) else 1, excerpt
    if parsed_exit is not None:
        if parsed_exit != 0:
            return False, parsed_exit, excerpt
        return True, 0, excerpt
    if status_attr == "success" or json_status_passed:
        return True, 0, excerpt
    # Fail-closed: cannot prove successful execution from unstructured output without exit metadata.
    return None, None, excerpt


def parse_verification_argv(command: str) -> list[str]:
    """Parse a single verification command into argv while rejecting shell chaining/redirections."""
    if not isinstance(command, str) or not command.strip():
        raise VerificationCommandError("Verification command must be a non-empty string.")

    raw = command.strip()
    _reject_shell_metacharacters(raw)

    tokens = _tokenize_command(raw)
    if not tokens:
        raise VerificationCommandError("Verification command produced no executable arguments.")
    return tokens


def execute_verification_argv(
    argv: Sequence[str],
    cwd: Path,
    *,
    display_command: str | None = None,
    timeout_seconds: float = 25.0,
    max_output_chars: int = 800,
    scrub_env: bool = True,
    cancel_event: threading.Event | None = None,
) -> VerificationEvidence:
    """Execute a pre-validated argv with `shell=False`, isolated process group, and descendant cleanup."""
    argv_list: list[str] = []
    for tok in argv:
        if not isinstance(tok, str):
            raise VerificationCommandError("Verification argv elements must be strings.")
        argv_list.append(tok)
    if not argv_list or not argv_list[0].strip():
        raise VerificationCommandError("Verification argv must start with a non-empty executable.")

    resolved_cwd = cwd.resolve()
    if not resolved_cwd.exists() or not resolved_cwd.is_dir():
        raise VerificationCommandError(f"Verification workspace directory does not exist: {resolved_cwd}")

    command_label = (display_command or " ".join(argv_list)).strip()
    started = time.monotonic()
    executed_at = datetime.now(UTC).isoformat()
    timed_out = False
    stdout_raw = ""
    stderr_raw = ""
    exit_code = 126
    child_env = _build_scrubbed_env() if scrub_env else None

    if cancel_event is not None and cancel_event.is_set():
        raise VerificationCancelledError("Verification was cancelled before process start.")

    popen_kwargs: dict[str, object] = {
        "cwd": str(resolved_cwd),
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "shell": False,
        "env": child_env,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    try:
        proc = subprocess.Popen(argv_list, **popen_kwargs)  # type: ignore[arg-type]
    except FileNotFoundError:
        exit_code = 127
        stderr_raw = f"Verification executable not found: {argv_list[0]!r}"
        return _build_evidence(
            command_label,
            tuple(argv_list),
            exit_code,
            started,
            False,
            stdout_raw,
            stderr_raw,
            max_output_chars,
            str(resolved_cwd),
            executed_at,
        )
    except OSError as exc:
        exit_code = 126
        stderr_raw = f"Failed to execute verification command: {exc}"
        return _build_evidence(
            command_label,
            tuple(argv_list),
            exit_code,
            started,
            False,
            stdout_raw,
            stderr_raw,
            max_output_chars,
            str(resolved_cwd),
            executed_at,
        )

    deadline = started + max(0.05, float(timeout_seconds))
    try:
        while True:
            if cancel_event is not None and cancel_event.is_set():
                _terminate_process_tree(proc)
                raise VerificationCancelledError("Verification execution cancelled.")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                exit_code = 124
                stdout_raw, stderr_raw = _terminate_process_tree(proc)
                if not stderr_raw.strip():
                    stderr_raw = f"Verification command timed out after {timeout_seconds:.1f}s."
                break
            slice_wait = min(0.05, remaining)
            try:
                stdout_raw, stderr_raw = proc.communicate(timeout=slice_wait)
                exit_code = int(proc.returncode if proc.returncode is not None else 1)
                break
            except subprocess.TimeoutExpired:
                continue
    except VerificationCancelledError:
        raise
    except BaseException:
        _terminate_process_tree(proc)
        raise

    return _build_evidence(
        command_label,
        tuple(argv_list),
        exit_code,
        started,
        timed_out,
        stdout_raw,
        stderr_raw,
        max_output_chars,
        str(resolved_cwd),
        executed_at,
    )


def execute_verification_command(
    command: str,
    cwd: Path,
    *,
    timeout_seconds: float = 25.0,
    max_output_chars: int = 800,
    scrub_env: bool = True,
    cancel_event: threading.Event | None = None,
) -> VerificationEvidence:
    """Parse and execute a single verification command via `execute_verification_argv`."""
    argv = parse_verification_argv(command)
    return execute_verification_argv(
        argv,
        cwd,
        display_command=command.strip(),
        timeout_seconds=timeout_seconds,
        max_output_chars=max_output_chars,
        scrub_env=scrub_env,
        cancel_event=cancel_event,
    )


def collect_git_changed_files(
    cwd: Path,
    *,
    base_ref: str | None = None,
    timeout_seconds: float = 15.0,
) -> DiffScopeSnapshot:
    """Collect working-tree (and optional base_ref..HEAD) changed files + snapshot SHA-256 using git."""
    resolved_cwd = cwd.resolve()
    if not resolved_cwd.exists() or not resolved_cwd.is_dir():
        return DiffScopeSnapshot(
            cwd=str(resolved_cwd),
            is_git_repo=False,
            files=(),
            error=f"Workspace directory does not exist: {resolved_cwd}",
        )

    try:
        proc = subprocess.run(
            ["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
            cwd=str(resolved_cwd),
            capture_output=True,
            text=False,
            timeout=timeout_seconds,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return DiffScopeSnapshot(
            cwd=str(resolved_cwd),
            is_git_repo=False,
            files=(),
            error=f"Unable to run git status: {exc}",
        )

    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip() or f"git status exited with {proc.returncode}"
        return DiffScopeSnapshot(cwd=str(resolved_cwd), is_git_repo=False, files=(), error=err)

    head_commit: str | None = None
    try:
        head_proc = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=str(resolved_cwd),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            shell=False,
        )
        if head_proc.returncode == 0 and head_proc.stdout.strip():
            head_commit = head_proc.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        head_commit = None

    changed: set[str] = set(_parse_git_porcelain_z(proc.stdout))

    if base_ref and base_ref.strip():
        clean_ref = base_ref.strip()
        if clean_ref.startswith("-"):
            return DiffScopeSnapshot(
                cwd=str(resolved_cwd),
                is_git_repo=True,
                files=tuple(sorted(changed)),
                head_commit=head_commit,
                error="Invalid git base_ref starting with '-'.",
            )
        try:
            diff_proc = subprocess.run(
                ["git", "diff", "--name-only", "-z", f"{clean_ref}...HEAD"],
                cwd=str(resolved_cwd),
                capture_output=True,
                text=False,
                timeout=timeout_seconds,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return DiffScopeSnapshot(
                cwd=str(resolved_cwd),
                is_git_repo=True,
                files=tuple(sorted(changed)),
                head_commit=head_commit,
                error=f"Unable to run git diff against {clean_ref!r}: {exc}",
            )
        if diff_proc.returncode != 0:
            err = diff_proc.stderr.decode("utf-8", errors="replace").strip() or "git diff failed"
            return DiffScopeSnapshot(
                cwd=str(resolved_cwd),
                is_git_repo=True,
                files=tuple(sorted(changed)),
                head_commit=head_commit,
                error=err,
            )
        for raw_entry in diff_proc.stdout.split(b"\x00"):
            if raw_entry:
                norm = normalize_repo_path(raw_entry.decode("utf-8", errors="replace"))
                if norm:
                    changed.add(norm)

    sorted_files = tuple(sorted(changed))
    digest_input = (
        f"head={head_commit or 'none'}\nbase={base_ref or ''}\nfiles=" + "\n".join(sorted_files)
    ).encode("utf-8") + b"\nporcelain=" + proc.stdout
    snapshot_sha256 = hashlib.sha256(digest_input).hexdigest()

    return DiffScopeSnapshot(
        cwd=str(resolved_cwd),
        is_git_repo=True,
        files=sorted_files,
        head_commit=head_commit,
        snapshot_sha256=snapshot_sha256,
    )


def is_unbounded_scope_pattern(raw_area: str, workspace_root: str | None = None) -> bool:
    """Return True if a `touched_areas` entry is empty, traversal, or an unbounded catch-all wildcard."""
    stripped = raw_area.strip().replace("\\", "/")
    if not stripped:
        return True
    norm = normalize_repo_path(stripped, workspace_root).rstrip("/")
    if not norm or ".." in norm.split("/"):
        return True
    if _WILDCARD_ONLY_RE.match(norm):
        return True
    segments = [seg for seg in norm.split("/") if seg]
    if not segments:
        return True
    # Reject patterns with no concrete directory/file anchor (e.g. `**/*`, `**/*.py`, `*/*`, `*/**`, `*`).
    first = segments[0]
    if "**" in first or _WILDCARD_ONLY_RE.match(first):
        return True
    if len(segments) == 1 and ("*" in first or "?" in first):
        # Single-segment wildcards like `*.py` or `*.*` match arbitrary top-level files; require a concrete prefix.
        prefix = first.split("*", 1)[0].split("?", 1)[0]
        if not prefix or prefix == ".":
            return True
    return False


def evaluate_diff_scope(
    changed_files: Sequence[str],
    touched_areas: Sequence[str],
    *,
    allowed_write_patterns: Sequence[str] = (),
    workspace_root: str | None = None,
) -> DiffScopeReport:
    """Verify every changed file falls within declared `touched_areas` or `allowed_write_patterns`."""
    valid_areas: list[str] = []
    ignored_catchalls: list[str] = []
    for raw_area in touched_areas:
        if is_unbounded_scope_pattern(raw_area, workspace_root):
            if raw_area.strip():
                ignored_catchalls.append(raw_area.strip())
            continue
        norm_area = normalize_repo_path(raw_area, workspace_root).rstrip("/")
        valid_areas.append(norm_area)

    checked: list[str] = []
    in_scope: list[str] = []
    allowlisted: list[str] = []
    unexpected: list[str] = []

    for raw_file in changed_files:
        norm_file = normalize_repo_path(raw_file, workspace_root)
        if not norm_file:
            continue
        checked.append(norm_file)
        if _matches_any_area(norm_file, valid_areas):
            in_scope.append(norm_file)
        elif allowed_write_patterns and matches_allowed_write_path(norm_file, allowed_write_patterns):
            allowlisted.append(norm_file)
        else:
            unexpected.append(norm_file)

    return DiffScopeReport(
        checked_files=tuple(checked),
        in_scope=tuple(in_scope),
        allowlisted=tuple(allowlisted),
        unexpected_files=tuple(unexpected),
        ignored_catchall_areas=tuple(ignored_catchalls),
    )


def _matches_any_area(norm_file: str, areas: Sequence[str]) -> bool:
    file_lower = norm_file.lower()
    for area in areas:
        area_lower = area.lower()
        if "*" in area or "?" in area:
            if matches_allowed_write_path(norm_file, (area,)):
                return True
        elif file_lower == area_lower or file_lower.startswith(f"{area_lower}/"):
            return True
    return False


def _parse_git_porcelain_z(payload: bytes) -> list[str]:
    entries = payload.split(b"\x00")
    files: list[str] = []
    idx = 0
    while idx < len(entries):
        entry = entries[idx]
        idx += 1
        if len(entry) < 4:
            continue
        status = entry[:2].decode("ascii", errors="replace")
        path_text = entry[3:].decode("utf-8", errors="replace")
        norm = normalize_repo_path(path_text)
        if norm:
            files.append(norm)
        if ("R" in status or "C" in status) and idx < len(entries):
            orig_text = entries[idx].decode("utf-8", errors="replace")
            idx += 1
            orig_norm = normalize_repo_path(orig_text)
            if orig_norm:
                files.append(orig_norm)
    return files


def _posix_pgrp_alive(pgid: int) -> bool:
    """Return True if any process remains alive in POSIX process group `pgid`."""
    try:
        os.killpg(pgid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _terminate_process_tree(proc: subprocess.Popen[str]) -> tuple[str, str]:
    """Terminate a verification process and all of its descendants, then reap output."""
    if os.name == "nt":
        if proc.poll() is None:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=5.0,
                    shell=False,
                )
            except (OSError, subprocess.TimeoutExpired):
                pass
            try:
                proc.kill()
            except OSError:
                pass
    else:
        # Signal and escalate against the entire isolated process group independently of
        # `proc.poll()`, so descendants that ignore SIGTERM after the parent exits are reaped.
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            if proc.poll() is None:
                proc.terminate()
        deadline = time.monotonic() + 0.25
        while _posix_pgrp_alive(proc.pid) and time.monotonic() < deadline:
            time.sleep(0.02)
        if _posix_pgrp_alive(proc.pid):
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            except OSError:
                if proc.poll() is None:
                    proc.kill()
    try:
        out, err = proc.communicate(timeout=2.0)
        return _coerce_text(out), _coerce_text(err)
    except subprocess.TimeoutExpired:
        if os.name != "nt":
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
        try:
            proc.kill()
        except OSError:
            pass
        try:
            out, err = proc.communicate(timeout=1.0)
            return _coerce_text(out), _coerce_text(err)
        except subprocess.TimeoutExpired:
            return "", ""


def _build_evidence(
    command_label: str,
    argv: tuple[str, ...],
    exit_code: int,
    started: float,
    timed_out: bool,
    stdout_raw: str,
    stderr_raw: str,
    max_output_chars: int,
    cwd_str: str,
    executed_at: str,
) -> VerificationEvidence:
    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    redacted_stdout = redact_secrets(stdout_raw)
    redacted_stderr = redact_secrets(stderr_raw)
    digest_payload = (
        f"exit={exit_code}\ntimed_out={timed_out}\n---stdout---\n{redacted_stdout}\n---stderr---\n{redacted_stderr}"
    ).encode("utf-8", errors="replace")
    output_sha256 = hashlib.sha256(digest_payload).hexdigest()
    return VerificationEvidence(
        command=command_label,
        argv=argv,
        exit_code=exit_code,
        duration_ms=duration_ms,
        timed_out=timed_out,
        stdout_excerpt=_tail_excerpt(redacted_stdout, max_output_chars),
        stderr_excerpt=_tail_excerpt(redacted_stderr, max_output_chars),
        output_sha256=output_sha256,
        cwd=cwd_str,
        executed_at=executed_at,
    )


def _tokenize_command(raw: str) -> list[str]:
    """Cross-platform quote-aware tokenizer preserving Windows drive backslashes and POSIX quote concatenation."""
    tokens: list[str] = []
    buf: list[str] = []
    has_token = False
    in_single = False
    in_double = False
    is_windows = os.name == "nt"
    idx = 0
    length = len(raw)

    while idx < length:
        ch = raw[idx]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                buf.append(ch)
            idx += 1
            continue

        if in_double:
            if ch == '"':
                in_double = False
                idx += 1
                continue
            if ch == "\\" and idx + 1 < length:
                nxt = raw[idx + 1]
                if nxt in ('"', "\\") or (not is_windows and nxt in ("$", "`")):
                    buf.append(nxt)
                    idx += 2
                    continue
            buf.append(ch)
            idx += 1
            continue

        if ch.isspace():
            if has_token:
                tokens.append("".join(buf))
                buf.clear()
                has_token = False
            idx += 1
            continue

        has_token = True
        if ch == "'":
            in_single = True
            idx += 1
            continue
        if ch == '"':
            in_double = True
            idx += 1
            continue
        if ch == "\\" and idx + 1 < length:
            nxt = raw[idx + 1]
            if not is_windows or nxt in ("'", '"'):
                buf.append(nxt)
                idx += 2
                continue
        buf.append(ch)
        idx += 1

    if in_single or in_double:
        raise VerificationCommandError("Unbalanced quotes in verification command.")
    if has_token:
        tokens.append("".join(buf))
    return tokens


def _reject_shell_metacharacters(raw: str) -> None:
    in_single = False
    in_double = False
    escaped = False
    length = len(raw)
    idx = 0
    while idx < length:
        ch = raw[idx]
        if escaped:
            escaped = False
            idx += 1
            continue
        if ch == "\\" and not in_single and os.name != "nt":
            escaped = True
            idx += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            idx += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            idx += 1
            continue
        if not in_single:
            if ch == "`" or (ch == "$" and idx + 1 < length and raw[idx + 1] == "("):
                raise VerificationCommandError(
                    "Command substitution is not permitted in verification commands; run one direct command."
                )
        if not in_single and not in_double and ch in _DISALLOWED_UNQUOTED_CHARS:
            raise VerificationCommandError(
                f"Shell operator {ch!r} is not permitted in verification commands; run one direct command."
            )
        idx += 1
    if in_single or in_double:
        raise VerificationCommandError("Unbalanced quotes in verification command.")


def _tail_excerpt(text: str, max_chars: int) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    compact = " ".join(stripped.splitlines())
    if len(compact) <= max_chars:
        return compact
    prefix = "[truncated] ... "
    budget = max(0, max_chars - len(prefix))
    return f"{prefix}{compact[-budget:].lstrip()}"


def _coerce_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _basename_executable(token: str) -> str:
    clean = token.strip().replace("\\", "/").rsplit("/", 1)[-1].lower()
    if clean.endswith(".exe"):
        clean = clean[:-4]
    return clean


def _build_scrubbed_env() -> dict[str, str]:
    """Return a copy of `os.environ` with common secret-bearing variables removed."""
    scrubbed: dict[str, str] = {}
    for key, val in os.environ.items():
        upper = key.upper()
        if any(tok in upper for tok in _SENSITIVE_ENV_TOKENS):
            continue
        scrubbed[key] = val
    return scrubbed
