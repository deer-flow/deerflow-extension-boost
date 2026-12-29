"""Evidence-backed verification runner and git diff-scope checker for Boost.

Design principles:
1. Tamper-evident verification: `execute_verification_command` runs the check via
   `subprocess.run(..., shell=False)` and derives pass/fail strictly from exit code
   and timeout status — the LLM cannot forge a passing result.
2. Secret-safe audit trail: stdout/stderr are redacted via `redact_secrets` before
   hashing or excerpt truncation so credentials never enter Boost state.
3. Diff-scope integrity: `collect_git_changed_files` and `evaluate_diff_scope`
   compare real repository changes against declared `touched_areas` and reject
   catch-all wildcard bypasses (`*`, `**`, `.`).
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from deerflow_extension_boost.sanitize import matches_allowed_write_path, normalize_repo_path, redact_secrets

_DISALLOWED_UNQUOTED_CHARS = frozenset({";", "|", "&", ">", "<", "\n", "\r", "`"})
_CATCHALL_AREAS = frozenset({"", ".", "./", "/", "*", "**", "**/*"})


class VerificationCommandError(ValueError):
    """Raised when a verification command string cannot be safely parsed for execution."""


@dataclass(frozen=True, slots=True)
class VerificationEvidence:
    """Real execution evidence captured from running a verification command."""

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
    """Actual changed files collected from the workspace git repository."""

    cwd: str
    is_git_repo: bool
    files: tuple[str, ...]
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


def execute_verification_command(
    command: str,
    cwd: Path,
    *,
    timeout_seconds: float = 120.0,
    max_output_chars: int = 800,
) -> VerificationEvidence:
    """Execute a verification command with `shell=False` and capture redacted evidence."""
    argv = parse_verification_argv(command)
    resolved_cwd = cwd.resolve()
    if not resolved_cwd.exists() or not resolved_cwd.is_dir():
        raise VerificationCommandError(f"Verification workspace directory does not exist: {resolved_cwd}")

    started = time.monotonic()
    executed_at = datetime.now(UTC).isoformat()
    timed_out = False
    stdout_raw = ""
    stderr_raw = ""

    try:
        completed = subprocess.run(
            argv,
            cwd=str(resolved_cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            shell=False,
        )
        exit_code = int(completed.returncode)
        stdout_raw = completed.stdout or ""
        stderr_raw = completed.stderr or ""
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = 124
        stdout_raw = _coerce_text(exc.stdout)
        stderr_raw = _coerce_text(exc.stderr) or f"Verification command timed out after {timeout_seconds:.1f}s."
    except FileNotFoundError:
        exit_code = 127
        stderr_raw = f"Verification executable not found: {argv[0]!r}"
    except OSError as exc:
        exit_code = 126
        stderr_raw = f"Failed to execute verification command: {exc}"

    duration_ms = max(0, int((time.monotonic() - started) * 1000))
    redacted_stdout = redact_secrets(stdout_raw)
    redacted_stderr = redact_secrets(stderr_raw)

    digest_payload = (
        f"exit={exit_code}\ntimed_out={timed_out}\n---stdout---\n{redacted_stdout}\n---stderr---\n{redacted_stderr}"
    ).encode("utf-8", errors="replace")
    output_sha256 = hashlib.sha256(digest_payload).hexdigest()

    return VerificationEvidence(
        command=command.strip(),
        argv=tuple(argv),
        exit_code=exit_code,
        duration_ms=duration_ms,
        timed_out=timed_out,
        stdout_excerpt=_tail_excerpt(redacted_stdout, max_output_chars),
        stderr_excerpt=_tail_excerpt(redacted_stderr, max_output_chars),
        output_sha256=output_sha256,
        cwd=str(resolved_cwd),
        executed_at=executed_at,
    )


def collect_git_changed_files(
    cwd: Path,
    *,
    base_ref: str | None = None,
    timeout_seconds: float = 15.0,
) -> DiffScopeSnapshot:
    """Collect working-tree (and optional base_ref..HEAD) changed files using git."""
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

    changed: set[str] = set(_parse_git_porcelain_z(proc.stdout))

    if base_ref and base_ref.strip():
        clean_ref = base_ref.strip()
        if clean_ref.startswith("-"):
            return DiffScopeSnapshot(
                cwd=str(resolved_cwd),
                is_git_repo=True,
                files=tuple(sorted(changed)),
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
                error=f"Unable to run git diff against {clean_ref!r}: {exc}",
            )
        if diff_proc.returncode != 0:
            err = diff_proc.stderr.decode("utf-8", errors="replace").strip() or "git diff failed"
            return DiffScopeSnapshot(
                cwd=str(resolved_cwd),
                is_git_repo=True,
                files=tuple(sorted(changed)),
                error=err,
            )
        for raw_entry in diff_proc.stdout.split(b"\x00"):
            if raw_entry:
                norm = normalize_repo_path(raw_entry.decode("utf-8", errors="replace"))
                if norm:
                    changed.add(norm)

    return DiffScopeSnapshot(
        cwd=str(resolved_cwd),
        is_git_repo=True,
        files=tuple(sorted(changed)),
    )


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
        norm_area = normalize_repo_path(raw_area, workspace_root).rstrip("/")
        if raw_area.strip().replace("\\", "/") in _CATCHALL_AREAS or norm_area in _CATCHALL_AREAS:
            if raw_area.strip():
                ignored_catchalls.append(raw_area.strip())
            continue
        if ".." in norm_area.split("/"):
            ignored_catchalls.append(raw_area.strip())
            continue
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
        # In `git status --porcelain=v1 -z`, renames/copies emit a second NUL-terminated original path.
        if ("R" in status or "C" in status) and idx < len(entries):
            orig_text = entries[idx].decode("utf-8", errors="replace")
            idx += 1
            orig_norm = normalize_repo_path(orig_text)
            if orig_norm:
                files.append(orig_norm)
    return files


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
                    "Command substitution is not permitted in `boost_run_verification`; run one direct command."
                )
        if not in_single and not in_double and ch in _DISALLOWED_UNQUOTED_CHARS:
            raise VerificationCommandError(
                f"Shell operator {ch!r} is not permitted in `boost_run_verification`; run one direct command."
            )
        idx += 1
    if in_single or in_double:
        raise VerificationCommandError("Unbalanced quotes in verification command.")


def _tail_excerpt(text: str, max_chars: int) -> str:
    stripped = text.strip()
    if not stripped:
        return ""
    # Collapse excess newlines for compact audit logs while preserving the tail (test summaries live at the end).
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
