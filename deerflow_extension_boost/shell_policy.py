"""Deterministic fail-closed shell command read/write classifier for Boost write gates.

Design principles:
1. Fail-closed by default: unknown binaries, unparseable quoting, command substitution,
   output redirections to files, and arbitrary script execution are classified as non-readonly.
2. Compound commands (pipelines, chains `&&`, `||`, `;`, newlines) are read-only ONLY if
   every individual segment is proven read-only.
3. Zero external dependencies (Python stdlib only), so the policy engine stays portable
   across DeerFlow, OpenCode, MCP, OpenHands, and LangGraph adapters.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Literal

ShellCategory = Literal["readonly", "write", "ambiguous", "empty"]

SHELL_TOOL_NAMES: frozenset[str] = frozenset(
    {
        "bash",
        "sh",
        "shell",
        "execute_command",
        "run_command",
        "terminal",
        "exec_command",
    }
)

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")

# Benign wrapper prefixes that forward execution to the next token without writing files.
_BENIGN_WRAPPERS: frozenset[str] = frozenset({"command", "time"})

# Commands that are strictly read-only inspection / formatting / text-processing utilities
# (when not combined with file redirections, which are caught before per-command checks).
# Tools with code-execution flags (`rg --pre`, `fd -x`) or arbitrary project code execution
# (`pytest`, `mypy`, etc.) are intentionally excluded and handled explicitly below.
_ALWAYS_READONLY_COMMANDS: frozenset[str] = frozenset(
    {
        "ls",
        "dir",
        "pwd",
        "cat",
        "head",
        "tail",
        "wc",
        "grep",
        "egrep",
        "fgrep",
        "ag",
        "ack",
        "tree",
        "stat",
        "file",
        "which",
        "where",
        "whereis",
        "type",
        "whoami",
        "id",
        "uname",
        "hostname",
        "date",
        "echo",
        "printf",
        "true",
        "false",
        "test",
        "[",
        "diff",
        "cmp",
        "comm",
        "uniq",
        "cut",
        "tr",
        "basename",
        "dirname",
        "realpath",
        "readlink",
        "jq",
        "md5sum",
        "sha256sum",
        "sha1sum",
        "cksum",
        "du",
        "df",
        "printenv",
        "ps",
        "nl",
        "tac",
        "rev",
        "strings",
        "hexdump",
        "xxd",
        "od",
        "bat",
        "less",
        "more",
    }
)

# Test runners and Python-plugin linters/typecheckers that execute arbitrary repository code
# (e.g. conftest.py, fixtures, plugins) and write caches, so they are denied fail-closed before 'execute'.
_CODE_EXEC_COMMANDS: frozenset[str] = frozenset(
    {
        "pytest",
        "py.test",
        "mypy",
        "pyright",
        "flake8",
        "pylint",
    }
)

# Commands known to mutate filesystem, repository, dependencies, or system state.
_EXPLICIT_WRITE_COMMANDS: frozenset[str] = frozenset(
    {
        "rm",
        "rmdir",
        "mv",
        "cp",
        "touch",
        "mkdir",
        "chmod",
        "chown",
        "chgrp",
        "ln",
        "dd",
        "truncate",
        "tee",
        "install",
        "patch",
        "tar",
        "unzip",
        "zip",
        "gzip",
        "gunzip",
        "wget",
        "pip",
        "pip3",
        "sudo",
        "su",
        "kill",
        "pkill",
        "killall",
        "systemctl",
        "docker",
        "kubectl",
        "eval",
        "exec",
        "source",
        ".",
        "bash",
        "sh",
        "zsh",
        "fish",
        "pwsh",
        "powershell",
        "cmd",
    }
)

# Git subcommands that never mutate the working tree or repository refs/config.
_GIT_READONLY_SUBCOMMANDS: frozenset[str] = frozenset(
    {
        "status",
        "diff",
        "log",
        "show",
        "rev-parse",
        "rev-list",
        "ls-files",
        "ls-tree",
        "grep",
        "blame",
        "shortlog",
        "describe",
        "merge-base",
        "cat-file",
        "for-each-ref",
        "show-ref",
        "name-rev",
        "check-ignore",
        "count-objects",
        "version",
        "help",
    }
)

# Git global flags that take a separate value argument before the subcommand.
_GIT_GLOBAL_VALUE_FLAGS: frozenset[str] = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
)

_FIND_MUTATING_FLAGS: frozenset[str] = frozenset(
    {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf", "-fls", "-fprint0"}
)


@dataclass(frozen=True, slots=True)
class ShellClassification:
    """Result of classifying a shell command for pre-execute write-gate enforcement."""

    readonly: bool
    category: ShellCategory
    reason: str
    matched_rule: str


def is_shell_tool(tool_name: str, extra_shell_tools: tuple[str, ...] = ()) -> bool:
    """Return True if `tool_name` is a recognized shell/command execution tool."""
    normalized = tool_name.strip().lower()
    if not normalized:
        return False
    return normalized in SHELL_TOOL_NAMES or normalized in extra_shell_tools


def classify_shell_command(command: str | None) -> ShellClassification:
    """Classify a shell command as read-only or non-read-only (fail-closed)."""
    if not isinstance(command, str) or not command.strip():
        return ShellClassification(
            readonly=False,
            category="empty",
            reason="Empty or missing shell command cannot be verified as read-only.",
            matched_rule="shell.empty_command",
        )

    raw = command.strip()

    # Step 1: Scan raw shell syntax outside quotes for command substitution, redirections,
    # backgrounding, or unbalanced quotes.
    syntax_check = _check_raw_shell_syntax(raw)
    if syntax_check is not None:
        return syntax_check

    # Step 2: Split compound chains/pipelines outside quotes and verify EVERY segment.
    segments = _split_compound_segments(raw)
    if not segments:
        return ShellClassification(
            readonly=False,
            category="ambiguous",
            reason="Shell command produced no inspectable segments.",
            matched_rule="shell.no_segments",
        )

    matched_rules: list[str] = []
    for segment in segments:
        verdict = _classify_single_segment(segment)
        if not verdict.readonly:
            return verdict
        matched_rules.append(verdict.matched_rule)

    return ShellClassification(
        readonly=True,
        category="readonly",
        reason=f"All {len(segments)} command segment(s) verified read-only.",
        matched_rule=",".join(matched_rules),
    )


def _check_raw_shell_syntax(raw: str) -> ShellClassification | None:
    """Reject dangerous shell constructs outside single quotes (fail-closed)."""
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

        if ch == "\\" and not in_single:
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

        # Backticks and $(...) execute inside double quotes too, not just unquoted.
        if not in_single:
            if ch == "`":
                return ShellClassification(
                    readonly=False,
                    category="write",
                    reason="Backtick command substitution cannot be verified as read-only.",
                    matched_rule="shell.command_substitution",
                )
            if ch == "$" and idx + 1 < length and raw[idx + 1] == "(":
                return ShellClassification(
                    readonly=False,
                    category="write",
                    reason="Subshell command substitution `$(...)` cannot be verified as read-only.",
                    matched_rule="shell.command_substitution",
                )

        if not in_single and not in_double:
            # Process substitution <(...) / >(...)
            if ch in ("<", ">") and idx + 1 < length and raw[idx + 1] == "(":
                return ShellClassification(
                    readonly=False,
                    category="write",
                    reason="Process substitution cannot be verified as read-only.",
                    matched_rule="shell.process_substitution",
                )
            # Here-doc / here-string
            if ch == "<" and idx + 1 < length and raw[idx + 1] == "<":
                return ShellClassification(
                    readonly=False,
                    category="ambiguous",
                    reason="Here-document/here-string input is not allowed in pre-execute shell read-only mode.",
                    matched_rule="shell.heredoc",
                )
            # Subshell grouping (...) or brace group { ... }
            if ch in ("(", ")"):
                return ShellClassification(
                    readonly=False,
                    category="ambiguous",
                    reason="Subshell grouping `(...)` is not allowed in pre-execute shell read-only mode.",
                    matched_rule="shell.subshell_group",
                )
            # Output redirection `>` (allow safe fd duplication `2>&1`, `1>&2` and `/dev/null` sinks)
            if ch == ">":
                safe_end = _match_safe_redirection(raw, idx)
                if safe_end is not None:
                    idx = safe_end
                    continue
                return ShellClassification(
                    readonly=False,
                    category="write",
                    reason="Shell output redirection (`>` / `>>`) can write or truncate files.",
                    matched_rule="shell.output_redirection",
                )
            # Combined `&>` / `&>>` redirection
            if ch == "&" and idx + 1 < length and raw[idx + 1] == ">":
                safe_end = _match_safe_redirection(raw, idx + 1)
                if safe_end is not None:
                    idx = safe_end
                    continue
                return ShellClassification(
                    readonly=False,
                    category="write",
                    reason="Shell combined output redirection (`&>`) can write or truncate files.",
                    matched_rule="shell.output_redirection",
                )

        idx += 1

    if in_single or in_double or escaped:
        return ShellClassification(
            readonly=False,
            category="ambiguous",
            reason="Unbalanced quotes or trailing escape in shell command.",
            matched_rule="shell.unbalanced_quotes",
        )
    return None


def _match_safe_redirection(raw: str, gt_idx: int) -> int | None:
    """If `raw[gt_idx:]` is a safe redirection (`>&1`, `>&2`, `>/dev/null`, `>>/dev/null`), return end index."""
    tail = raw[gt_idx:]
    m_fd = re.match(r"^>&[12](?=\s|$|[;|&])", tail)
    if m_fd:
        return gt_idx + m_fd.end()
    m_null = re.match(r"^>>?\s*/dev/null(?=\s|$|[;|&])", tail)
    if m_null:
        return gt_idx + m_null.end()
    return None


def _split_compound_segments(raw: str) -> list[str]:
    """Split a shell command on unquoted `&&`, `||`, `|`, `;`, `&`, and newlines."""
    segments: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    length = len(raw)
    idx = 0

    while idx < length:
        ch = raw[idx]
        if escaped:
            buf.append(ch)
            escaped = False
            idx += 1
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            idx += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            idx += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            idx += 1
            continue

        if not in_single and not in_double:
            # Preserve safe fd redirection tokens like 2>&1 or &>/dev/null inside the segment.
            if ch == ">" and _match_safe_redirection(raw, idx) is not None:
                end = _match_safe_redirection(raw, idx)
                assert end is not None
                buf.append(raw[idx:end])
                idx = end
                continue
            if ch == "&" and idx + 1 < length and raw[idx + 1] == ">":
                end = _match_safe_redirection(raw, idx + 1)
                if end is not None:
                    buf.append(raw[idx:end])
                    idx = end
                    continue
            if ch in (";", "\n"):
                piece = "".join(buf).strip()
                if piece:
                    segments.append(piece)
                buf.clear()
                idx += 1
                continue
            if ch in ("|", "&"):
                piece = "".join(buf).strip()
                if piece:
                    segments.append(piece)
                buf.clear()
                if idx + 1 < length and raw[idx + 1] == ch:
                    idx += 2
                else:
                    idx += 1
                continue

        buf.append(ch)
        idx += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _strip_safe_redirection_tokens(tokens: list[str]) -> list[str]:
    """Drop benign fd redirections (`2>&1`, `1>&2`, `2>/dev/null`, `>/dev/null`) from tokens."""
    cleaned: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if re.fullmatch(r"(?:[012&])?>&[12]", tok) or re.fullmatch(r"(?:[012&])?>>?/dev/null", tok):
            continue
        if re.fullmatch(r"(?:[012&])?>>?", tok):
            skip_next = True
            continue
        cleaned.append(tok)
    return cleaned


def _classify_single_segment(segment: str) -> ShellClassification:
    try:
        tokens = shlex.split(segment, posix=True)
    except ValueError:
        return ShellClassification(
            readonly=False,
            category="ambiguous",
            reason=f"Could not parse shell segment safely: {segment!r}",
            matched_rule="shell.parse_error",
        )

    tokens = _strip_safe_redirection_tokens(tokens)

    # Strip leading KEY=VALUE environment assignments and benign wrapper commands.
    while tokens:
        head = tokens[0]
        if _ENV_ASSIGN_RE.match(head):
            tokens = tokens[1:]
            continue
        base = _basename_cmd(head)
        if base == "env":
            tokens = tokens[1:]
            while tokens and (tokens[0].startswith("-") or _ENV_ASSIGN_RE.match(tokens[0])):
                tokens = tokens[1:]
            continue
        if base in _BENIGN_WRAPPERS:
            tokens = tokens[1:]
            continue
        if base == "timeout":
            tokens = tokens[1:]
            while tokens and tokens[0].startswith("-"):
                flag = tokens[0]
                tokens = tokens[1:]
                if flag in ("-k", "-s", "--kill-after", "--signal") and tokens:
                    tokens = tokens[1:]
            if tokens:
                tokens = tokens[1:]  # drop duration argument
            continue
        if base == "nice":
            tokens = tokens[1:]
            while tokens and tokens[0].startswith("-"):
                flag = tokens[0]
                tokens = tokens[1:]
                if flag == "-n" and tokens:
                    tokens = tokens[1:]
            continue
        break

    if not tokens:
        return ShellClassification(
            readonly=True,
            category="readonly",
            reason="Environment-only segment without side effects.",
            matched_rule="shell.env_only",
        )

    cmd = _basename_cmd(tokens[0])
    args = tokens[1:]

    if cmd in _EXPLICIT_WRITE_COMMANDS:
        return ShellClassification(
            readonly=False,
            category="write",
            reason=f"Shell command {cmd!r} is mutating or privileged and is blocked before 'execute'.",
            matched_rule=f"shell.write_cmd.{cmd}",
        )

    if cmd in _CODE_EXEC_COMMANDS:
        return ShellClassification(
            readonly=False,
            category="write",
            reason=(
                f"Shell command {cmd!r} executes repository code/plugins or writes caches "
                "and is blocked fail-closed before 'execute'."
            ),
            matched_rule=f"shell.code_exec.{cmd}",
        )

    if cmd in _ALWAYS_READONLY_COMMANDS:
        return ShellClassification(
            readonly=True,
            category="readonly",
            reason=f"Read-only command {cmd!r} allowed.",
            matched_rule=f"shell.readonly.{cmd}",
        )

    if cmd == "rg":
        return _classify_rg(args)

    if cmd in ("fd", "fdfind"):
        return _classify_fd(cmd, args)

    if cmd == "sort":
        if any(a in ("-o", "--output") or a.startswith("--output=") for a in args):
            return ShellClassification(
                readonly=False,
                category="write",
                reason="`sort -o/--output` writes to a file and is blocked before 'execute'.",
                matched_rule="shell.write_cmd.sort_output",
            )
        return ShellClassification(True, "readonly", "Read-only `sort` allowed.", "shell.readonly.sort")

    if cmd == "find":
        for a in args:
            if a in _FIND_MUTATING_FLAGS:
                return ShellClassification(
                    readonly=False,
                    category="write",
                    reason=f"`find {a}` can mutate files or execute commands and is blocked before 'execute'.",
                    matched_rule="shell.write_cmd.find_mutating",
                )
        return ShellClassification(True, "readonly", "Read-only `find` allowed.", "shell.readonly.find")

    if cmd == "sed":
        return _classify_sed(args)

    if cmd in ("awk", "gawk", "mawk"):
        return _classify_awk(cmd, args)

    if cmd == "xargs":
        return _classify_xargs(args)

    if cmd == "git":
        return _classify_git(args)

    if cmd == "ruff":
        return _classify_ruff(args)

    if cmd == "tsc":
        if "--noEmit" in args or "--version" in args or "-v" in args:
            return ShellClassification(True, "readonly", "Read-only `tsc --noEmit` allowed.", "shell.readonly.tsc")
        return ShellClassification(
            False, "write", "`tsc` without `--noEmit` emits files and is blocked before 'execute'.", "shell.write.tsc"
        )

    if cmd in ("python", "python3", "py"):
        return _classify_python(args)

    if cmd == "uv":
        return _classify_uv(args)

    if cmd in ("npm", "pnpm", "yarn"):
        return _classify_js_pkg_manager(cmd, args)

    if cmd == "cargo":
        return _classify_cargo(args)

    if cmd == "go":
        return _classify_go(args)

    if cmd == "gh":
        return _classify_gh(args)

    if cmd == "curl":
        if any(
            a
            in (
                "-o",
                "--output",
                "-O",
                "--remote-name",
                "-X",
                "--request",
                "-d",
                "--data",
                "--data-raw",
                "--data-binary",
                "-F",
                "--form",
            )
            for a in args
        ):
            return ShellClassification(
                False,
                "write",
                "Mutating or file-writing `curl` flags are blocked before 'execute'.",
                "shell.write.curl",
            )
        return ShellClassification(
            False,
            "ambiguous",
            "Network `curl` calls are not allowlisted in pre-execute shell read-only mode.",
            "shell.ambiguous.curl",
        )

    return ShellClassification(
        readonly=False,
        category="ambiguous",
        reason=f"Unrecognized shell command {cmd!r} is denied fail-closed before 'execute'.",
        matched_rule=f"shell.unknown.{cmd}",
    )


def _basename_cmd(token: str) -> str:
    clean = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if clean.endswith(".exe"):
        clean = clean[:-4]
    return clean


def _classify_sed(args: list[str]) -> ShellClassification:
    for a in args:
        if a == "-i" or a.startswith("-i") or a == "--in-place" or a.startswith("--in-place="):
            return ShellClassification(
                False,
                "write",
                "`sed -i` edits files in place and is blocked before 'execute'.",
                "shell.write.sed_inplace",
            )
        if a in ("-f", "--file"):
            return ShellClassification(
                False,
                "ambiguous",
                "`sed -f` script file cannot be statically verified as read-only.",
                "shell.ambiguous.sed_file",
            )
    # Reject sed write/execute script verbs (`w file`, `e`) inside expressions.
    joined = " ".join(args)
    if re.search(r"(?:^|[;\s])(?:w\s+\S|e(?:\s|$))", joined):
        return ShellClassification(
            False, "write", "`sed` write/execute expression is blocked before 'execute'.", "shell.write.sed_expr"
        )
    return ShellClassification(True, "readonly", "Read-only `sed` allowed.", "shell.readonly.sed")


def _classify_awk(cmd: str, args: list[str]) -> ShellClassification:
    for a in args:
        if a in ("-i", "--include", "-f", "--file") or a.startswith("--include="):
            return ShellClassification(
                False, "write", f"`{cmd} {a}` can mutate files or load external scripts.", f"shell.write.{cmd}"
            )
    joined = " ".join(args)
    if any(danger in joined for danger in ("system(", "getline", ">", "|")):
        return ShellClassification(
            False, "write", f"`{cmd}` program contains shell/output primitives.", f"shell.write.{cmd}_program"
        )
    return ShellClassification(True, "readonly", f"Read-only `{cmd}` allowed.", f"shell.readonly.{cmd}")


def _classify_xargs(args: list[str]) -> ShellClassification:
    # Skip xargs flags to find the delegated command.
    idx = 0
    value_flags = {
        "-I",
        "-L",
        "-n",
        "-P",
        "-d",
        "-E",
        "-s",
        "-a",
        "--max-args",
        "--max-procs",
        "--replace",
        "--delimiter",
    }
    while idx < len(args) and args[idx].startswith("-"):
        flag = args[idx]
        idx += 1
        if flag in value_flags and idx < len(args):
            idx += 1
    if idx >= len(args):
        return ShellClassification(True, "readonly", "Bare `xargs` (echo) allowed.", "shell.readonly.xargs_echo")
    sub = " ".join(shlex.quote(tok) for tok in args[idx:])
    sub_verdict = _classify_single_segment(sub)
    if not sub_verdict.readonly:
        return ShellClassification(
            False,
            sub_verdict.category,
            f"`xargs` delegates to non-read-only command: {sub_verdict.reason}",
            f"shell.xargs.{sub_verdict.matched_rule}",
        )
    return ShellClassification(
        True,
        "readonly",
        f"Read-only `xargs` -> {sub_verdict.reason}",
        f"shell.readonly.xargs.{sub_verdict.matched_rule}",
    )


def _classify_rg(args: list[str]) -> ShellClassification:
    for a in args:
        if a in ("--pre", "--pre-glob") or a.startswith(("--pre=", "--pre-glob=")):
            return ShellClassification(
                False,
                "write",
                "`rg --pre` executes an arbitrary preprocessor command and is blocked before 'execute'.",
                "shell.write.rg_pre",
            )
    return ShellClassification(True, "readonly", "Read-only `rg` search allowed.", "shell.readonly.rg")


def _classify_fd(cmd: str, args: list[str]) -> ShellClassification:
    for a in args:
        if a in ("-x", "-X", "--exec", "--exec-batch") or a.startswith(("--exec=", "--exec-batch=")):
            return ShellClassification(
                False,
                "write",
                f"`{cmd} {a}` executes commands per match and is blocked before 'execute'.",
                "shell.write.fd_exec",
            )
    return ShellClassification(True, "readonly", f"Read-only `{cmd}` search allowed.", f"shell.readonly.{cmd}")


def _classify_git(args: list[str]) -> ShellClassification:
    idx = 0
    while idx < len(args) and args[idx].startswith("-"):
        flag = args[idx]
        if flag in ("--version", "--help"):
            return ShellClassification(True, "readonly", "Read-only `git` metadata allowed.", "shell.readonly.git")
        if flag in ("-c", "--config-env") or flag.startswith("-c"):
            return ShellClassification(
                False,
                "write",
                "`git -c` config overrides can execute hooks/aliases and are blocked before 'execute'.",
                "shell.write.git.config_override",
            )
        if flag == "--exec-path" or flag.startswith("--exec-path="):
            return ShellClassification(
                False,
                "write",
                "`git --exec-path` overrides executable lookup and is blocked before 'execute'.",
                "shell.write.git.exec_flag",
            )
        idx += 1
        if flag in _GIT_GLOBAL_VALUE_FLAGS and idx < len(args):
            idx += 1
    if idx >= len(args):
        return ShellClassification(True, "readonly", "Bare `git` help allowed.", "shell.readonly.git")

    sub = args[idx].lower()
    sub_args = args[idx + 1 :]

    if any(
        a in ("--ext-diff", "--textconv", "--upload-pack")
        or a.startswith(("--ext-diff=", "--textconv=", "--upload-pack="))
        for a in sub_args
    ):
        return ShellClassification(
            False,
            "write",
            f"`git {sub}` with external diff/textconv/upload-pack helper is blocked before 'execute'.",
            "shell.write.git.exec_flag",
        )

    if any(a == "--output" or a.startswith("--output=") for a in sub_args):
        return ShellClassification(
            False,
            "write",
            f"`git {sub} --output` writes to a file and is blocked before 'execute'.",
            f"shell.write.git.{sub}_output",
        )

    if sub in _GIT_READONLY_SUBCOMMANDS:
        return ShellClassification(True, "readonly", f"Read-only `git {sub}` allowed.", f"shell.readonly.git.{sub}")

    if sub == "branch":
        mutating = {
            "-d",
            "-D",
            "-m",
            "-M",
            "-c",
            "-C",
            "--delete",
            "--move",
            "--copy",
            "-f",
            "--force",
            "--set-upstream-to",
            "-u",
            "--unset-upstream",
        }
        if any(a in mutating for a in sub_args):
            return ShellClassification(
                False, "write", "Mutating `git branch` operation is blocked before 'execute'.", "shell.write.git.branch"
            )
        # Allow listing flags only (reject creating a new branch via positional name; note `-l` is `--create-reflog`).
        positional = [a for a in sub_args if not a.startswith("-")]
        if positional and not any(a in ("--list", "--contains", "--merged", "--no-merged") for a in sub_args):
            return ShellClassification(
                False,
                "write",
                "`git branch <name>` creates a branch and is blocked before 'execute'.",
                "shell.write.git.branch_create",
            )
        return ShellClassification(
            True, "readonly", "Read-only `git branch` listing allowed.", "shell.readonly.git.branch"
        )

    if sub == "tag":
        if not sub_args or any(a in ("-l", "--list", "-v", "--verify") for a in sub_args):
            if not any(a in ("-d", "--delete", "-a", "-s", "-f", "--force") for a in sub_args):
                return ShellClassification(
                    True, "readonly", "Read-only `git tag` listing allowed.", "shell.readonly.git.tag"
                )
        return ShellClassification(
            False, "write", "Mutating `git tag` operation is blocked before 'execute'.", "shell.write.git.tag"
        )

    if sub == "remote":
        if not sub_args or sub_args[0] in ("-v", "--verbose", "show", "get-url"):
            return ShellClassification(
                True, "readonly", "Read-only `git remote` inspection allowed.", "shell.readonly.git.remote"
            )
        return ShellClassification(
            False, "write", "Mutating `git remote` operation is blocked before 'execute'.", "shell.write.git.remote"
        )

    if sub == "config":
        if any(
            a in ("-l", "--list", "--get", "--get-all", "--get-regexp", "--show-origin") for a in sub_args
        ) and not any(
            a in ("--unset", "--unset-all", "--add", "--replace-all", "--remove-section", "--rename-section")
            for a in sub_args
        ):
            return ShellClassification(
                True, "readonly", "Read-only `git config` query allowed.", "shell.readonly.git.config"
            )
        return ShellClassification(
            False, "write", "Mutating `git config` operation is blocked before 'execute'.", "shell.write.git.config"
        )

    if sub == "worktree" and sub_args and sub_args[0] == "list":
        return ShellClassification(
            True, "readonly", "Read-only `git worktree list` allowed.", "shell.readonly.git.worktree_list"
        )

    if sub == "stash" and sub_args and sub_args[0] in ("list", "show"):
        return ShellClassification(
            True, "readonly", f"Read-only `git stash {sub_args[0]}` allowed.", "shell.readonly.git.stash_list"
        )

    if sub == "reflog" and (not sub_args or sub_args[0] == "show" or sub_args[0].startswith("-")):
        return ShellClassification(True, "readonly", "Read-only `git reflog` allowed.", "shell.readonly.git.reflog")

    return ShellClassification(
        False,
        "write",
        f"`git {sub}` can modify repository or working-tree state and is blocked before 'execute'.",
        f"shell.write.git.{sub}",
    )


def _classify_ruff(args: list[str]) -> ShellClassification:
    if not args or args[0] in ("--version", "-V", "version", "rule", "linter"):
        return ShellClassification(True, "readonly", "Read-only `ruff` metadata allowed.", "shell.readonly.ruff")
    sub = args[0]
    rest = args[1:]
    if sub == "check":
        if any(
            a in ("--fix", "--unsafe-fixes", "--fix-only", "-f", "-o", "--output-file")
            or a.startswith("--output-file=")
            for a in rest
        ):
            return ShellClassification(
                False,
                "write",
                "`ruff check` with `--fix` or `--output-file` writes files and is blocked before 'execute'.",
                "shell.write.ruff_fix",
            )
        if "--no-cache" not in rest and "-n" not in rest:
            return ShellClassification(
                False,
                "write",
                "`ruff check` writes `.ruff_cache` unless `--no-cache` (`-n`) is passed.",
                "shell.write.ruff_cache",
            )
        return ShellClassification(
            True, "readonly", "Read-only `ruff check --no-cache` allowed.", "shell.readonly.ruff_check"
        )
    if sub == "format":
        if "--check" in rest or "--diff" in rest:
            return ShellClassification(
                True, "readonly", "Read-only `ruff format --check` allowed.", "shell.readonly.ruff_format_check"
            )
        return ShellClassification(
            False, "write", "`ruff format` without `--check`/`--diff` rewrites files.", "shell.write.ruff_format"
        )
    return ShellClassification(
        False, "ambiguous", f"`ruff {sub}` is not allowlisted as read-only.", f"shell.ambiguous.ruff.{sub}"
    )


def _classify_python(args: list[str]) -> ShellClassification:
    if not args or args[0] in ("--version", "-V"):
        return ShellClassification(
            True, "readonly", "Read-only `python --version` allowed.", "shell.readonly.python_version"
        )
    if args[0] == "-m" and len(args) >= 2:
        mod = args[1]
        mod_args = args[2:]
        if mod in ("pytest", "unittest", "mypy", "flake8", "pylint", "pyright"):
            return ShellClassification(
                False,
                "write",
                (
                    f"`python -m {mod}` executes repository code/plugins or writes caches "
                    "and is blocked fail-closed before 'execute'."
                ),
                f"shell.code_exec.python_m.{mod}",
            )
        if mod == "ruff":
            return _classify_ruff(mod_args)
        if mod == "pip" and mod_args and mod_args[0] in ("list", "show", "freeze", "check"):
            return ShellClassification(
                True, "readonly", f"Read-only `python -m pip {mod_args[0]}` allowed.", "shell.readonly.pip_inspect"
            )
        return ShellClassification(
            False,
            "write",
            f"`python -m {mod}` is not allowlisted as read-only before 'execute'.",
            f"shell.write.python_m.{mod}",
        )
    return ShellClassification(
        False,
        "write",
        "Arbitrary Python execution (`python -c` / script) can write files and is blocked before 'execute'.",
        "shell.write.python_exec",
    )


def _classify_uv(args: list[str]) -> ShellClassification:
    if not args or args[0] in ("--version", "-V", "version", "tree"):
        return ShellClassification(True, "readonly", "Read-only `uv` inspection allowed.", "shell.readonly.uv")
    sub = args[0]
    rest = args[1:]
    if sub == "pip" and rest and rest[0] in ("list", "show", "freeze", "check"):
        return ShellClassification(True, "readonly", f"Read-only `uv pip {rest[0]}` allowed.", "shell.readonly.uv_pip")
    if sub == "run" and rest:
        # `uv run` mutates the virtual environment unless `--no-sync` is passed and no package install flags are used.
        idx = 0
        has_no_sync = False
        val_flags = {"--project", "--directory", "--python", "-p"}
        mutating_flags = {"--with", "--with-editable", "--from", "--refresh", "--reinstall"}
        while idx < len(rest) and rest[idx].startswith("-"):
            f = rest[idx]
            if f in mutating_flags or any(f.startswith(f"{mf}=") for mf in mutating_flags):
                return ShellClassification(
                    False,
                    "write",
                    f"`uv run {f}` can install or modify packages and is blocked before 'execute'.",
                    "shell.write.uv.run_sync",
                )
            if f == "--no-sync":
                has_no_sync = True
            idx += 1
            if f in val_flags and idx < len(rest):
                idx += 1
        if not has_no_sync:
            return ShellClassification(
                False,
                "write",
                "`uv run` without `--no-sync` can mutate the environment and is blocked before 'execute'.",
                "shell.write.uv.run_sync",
            )
        if idx < len(rest):
            inner = " ".join(shlex.quote(t) for t in rest[idx:])
            return _classify_single_segment(inner)
    return ShellClassification(
        False,
        "write",
        f"`uv {sub}` can mutate environments/files and is blocked before 'execute'.",
        f"shell.write.uv.{sub}",
    )


def _classify_js_pkg_manager(cmd: str, args: list[str]) -> ShellClassification:
    if not args or args[0] in ("--version", "-v", "list", "ls", "outdated", "why"):
        return ShellClassification(True, "readonly", f"Read-only `{cmd}` inspection allowed.", f"shell.readonly.{cmd}")
    sub = args[0]
    if sub in ("test", "typecheck", "lint", "check", "run"):
        return ShellClassification(
            False,
            "write",
            f"`{cmd} {sub}` executes arbitrary package scripts and is blocked fail-closed before 'execute'.",
            f"shell.code_exec.{cmd}.{sub}",
        )
    return ShellClassification(
        False,
        "write",
        f"`{cmd} {sub}` can mutate packages or files and is blocked before 'execute'.",
        f"shell.write.{cmd}.{sub}",
    )


def _classify_cargo(args: list[str]) -> ShellClassification:
    if not args or args[0] in ("--version", "-V", "metadata", "tree"):
        return ShellClassification(True, "readonly", "Read-only `cargo` metadata allowed.", "shell.readonly.cargo")
    sub = args[0]
    if sub == "fmt" and "--check" in args:
        return ShellClassification(
            True, "readonly", "Read-only `cargo fmt --check` allowed.", "shell.readonly.cargo.fmt"
        )
    if sub in ("check", "test", "clippy"):
        return ShellClassification(
            False,
            "write",
            f"`cargo {sub}` compiles build scripts/tests and writes target artifacts; blocked before 'execute'.",
            f"shell.code_exec.cargo.{sub}",
        )
    return ShellClassification(
        False,
        "write",
        f"`cargo {sub}` can mutate files/artifacts and is blocked before 'execute'.",
        f"shell.write.cargo.{sub}",
    )


def _classify_go(args: list[str]) -> ShellClassification:
    if not args or args[0] in ("version", "env", "list"):
        return ShellClassification(True, "readonly", "Read-only `go` inspection allowed.", "shell.readonly.go")
    if args[0] in ("vet", "test"):
        return ShellClassification(
            False,
            "write",
            f"`go {args[0]}` executes repository tests/analysis and writes build cache; blocked before 'execute'.",
            f"shell.code_exec.go.{args[0]}",
        )
    return ShellClassification(
        False, "write", f"`go {args[0]}` is not allowlisted as read-only before 'execute'.", f"shell.write.go.{args[0]}"
    )


def _classify_gh(args: list[str]) -> ShellClassification:
    if not args or args[0] in ("--version", "status"):
        return ShellClassification(True, "readonly", "Read-only `gh` allowed.", "shell.readonly.gh")
    if (
        len(args) >= 2
        and args[0] in ("pr", "issue", "repo", "run")
        and args[1] in ("view", "list", "checks", "diff", "status")
    ):
        return ShellClassification(
            True, "readonly", f"Read-only `gh {args[0]} {args[1]}` allowed.", f"shell.readonly.gh.{args[0]}_{args[1]}"
        )
    if args[0] == "api":
        mutating_flags = {"-X", "--method", "-f", "-F", "--raw-field", "--field", "--input"}
        if any(a in mutating_flags for a in args[1:]):
            return ShellClassification(
                False, "write", "Mutating `gh api` call is blocked before 'execute'.", "shell.write.gh.api"
            )
        return ShellClassification(True, "readonly", "Read-only `gh api` GET allowed.", "shell.readonly.gh.api")
    return ShellClassification(
        False,
        "write",
        f"Mutating or unrecognized `gh {' '.join(args[:2])}` is blocked before 'execute'.",
        "shell.write.gh",
    )
