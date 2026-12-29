"""Deterministic fail-closed shell command read/write classifier for Boost write gates.

Security boundary note:
This classifier is a phase-governance policy guardrail, NOT an OS or container
isolation boundary. Always pair it with DeerFlow's host sandbox for filesystem
and process isolation.

Design principles:
1. Fail-closed by default: unknown binaries, unparseable quoting, command substitution,
   output redirections to files, combined/attached write flags, and arbitrary code
   execution are classified as non-readonly.
2. Compound commands (pipelines, chains `&&`, `||`, `;`, newlines) are read-only ONLY if
   every individual segment is proven read-only.
3. Literal separators inside quoted arguments (`rg 'a;b'`, `grep 'foo|bar'`, `grep '>'`)
   are preserved as data rather than treated as shell operators or redirections.
4. Zero external dependencies (Python stdlib only), so the policy engine stays portable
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

# Commands that are strictly read-only stdout inspection / text-processing utilities
# with no file-output or external-command-execution flags (when not combined with
# shell redirections, which are rejected before per-command checks).
# Tools with write/exec flags (`rg --pre`, `fd -x`, `xxd in out`, `sed`, `sort`, `less`)
# or arbitrary project code execution (`pytest`, `mypy`, etc.) are intentionally excluded.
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
        "stat",
        "file",
        "which",
        "where",
        "whereis",
        "type",
        "whoami",
        "id",
        "uname",
        "echo",
        "printf",
        "true",
        "false",
        "test",
        "[",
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
        "od",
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


def _strip_unquoted_safe_redirections(segment: str) -> str:
    """Remove only UNQUOTED benign fd redirections (`2>&1`, `>/dev/null`) while preserving quoted literals."""
    out: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    idx = 0
    length = len(segment)

    while idx < length:
        ch = segment[idx]
        if escaped:
            out.append(ch)
            escaped = False
            idx += 1
            continue
        if ch == "\\" and not in_single:
            out.append(ch)
            escaped = True
            idx += 1
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            idx += 1
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            idx += 1
            continue

        if not in_single and not in_double:
            # Check fd-prefixed safe redirection at token boundary (e.g. `2>&1`, `2>/dev/null`, `&>/dev/null`).
            if ch in ("0", "1", "2", "&") and (idx == 0 or segment[idx - 1].isspace()):
                if idx + 1 < length and segment[idx + 1] == ">":
                    end = _match_safe_redirection(segment, idx + 1)
                    if end is not None:
                        out.append(" ")
                        idx = end
                        continue
            if ch == ">":
                end = _match_safe_redirection(segment, idx)
                if end is not None:
                    out.append(" ")
                    idx = end
                    continue

        out.append(ch)
        idx += 1

    return "".join(out).strip()


def _classify_single_segment(segment: str) -> ShellClassification:
    cleaned_segment = _strip_unquoted_safe_redirections(segment)
    try:
        tokens = shlex.split(cleaned_segment, posix=True)
    except ValueError:
        return ShellClassification(
            readonly=False,
            category="ambiguous",
            reason=f"Could not parse shell segment safely: {segment!r}",
            matched_rule="shell.parse_error",
        )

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
        return _classify_sort(args)

    if cmd == "xxd":
        return _classify_xxd(args)

    if cmd == "diff":
        return _classify_diff(args)

    if cmd == "tree":
        return _classify_tree(args)

    if cmd == "bat":
        return _classify_bat(args)

    if cmd == "date":
        return _classify_date(args)

    if cmd == "hostname":
        return _classify_hostname(args)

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


def _classify_sort(args: list[str]) -> ShellClassification:
    for a in args:
        if a == "--":
            break
        if a in ("--output", "--compress-program") or a.startswith(("--output=", "--compress-program=")):
            rule = "shell.write_cmd.sort_exec" if a.startswith("--compress") else "shell.write_cmd.sort_output"
            return ShellClassification(
                False,
                "write",
                f"`sort {a}` writes files or executes an external compressor and is blocked before 'execute'.",
                rule,
            )
        if a.startswith("-") and not a.startswith("--") and "o" in a[1:]:
            return ShellClassification(
                False,
                "write",
                f"`sort {a}` writes to an output file (`-o`) and is blocked before 'execute'.",
                "shell.write_cmd.sort_output",
            )
    return ShellClassification(True, "readonly", "Read-only `sort` allowed.", "shell.readonly.sort")


def _classify_xxd(args: list[str]) -> ShellClassification:
    # `xxd` writes to disk when given `-r` (revert) or a 2nd positional output file (`xxd in out`).
    value_flags = {"-c", "-cols", "-g", "-groupsize", "-l", "-len", "-o", "-s", "-seek", "-n", "-name"}
    positionals = 0
    idx = 0
    after_double_dash = False
    while idx < len(args):
        tok = args[idx]
        idx += 1
        if after_double_dash:
            positionals += 1
            continue
        if tok == "--":
            after_double_dash = True
            continue
        if tok in ("-r", "-revert", "--revert") or (
            tok.startswith("-") and not tok.startswith("--") and "r" in tok[1:]
        ):
            return ShellClassification(
                False,
                "write",
                "`xxd -r` reverts hex dumps into binary output and is blocked before 'execute'.",
                "shell.write.xxd_revert",
            )
        if tok.startswith("-"):
            if tok in value_flags and idx < len(args):
                idx += 1
            continue
        positionals += 1
        if positionals > 1:
            return ShellClassification(
                False,
                "write",
                "`xxd <infile> <outfile>` writes to `<outfile>` and is blocked before 'execute'.",
                "shell.write.xxd_output",
            )
    return ShellClassification(True, "readonly", "Read-only `xxd` stdout dump allowed.", "shell.readonly.xxd")


def _classify_diff(args: list[str]) -> ShellClassification:
    for a in args:
        if a == "--":
            break
        if a == "--output" or a.startswith("--output="):
            return ShellClassification(
                False,
                "write",
                "`diff --output` writes to a file and is blocked before 'execute'.",
                "shell.write.diff_output",
            )
    return ShellClassification(True, "readonly", "Read-only `diff` allowed.", "shell.readonly.diff")


def _classify_tree(args: list[str]) -> ShellClassification:
    for a in args:
        if a == "--":
            break
        if a in ("--output", "-o") or a.startswith("--output=") or (
            a.startswith("-") and not a.startswith("--") and "o" in a[1:]
        ):
            return ShellClassification(
                False,
                "write",
                f"`tree {a}` writes output to a file (`-o`) and is blocked before 'execute'.",
                "shell.write.tree_output",
            )
    return ShellClassification(True, "readonly", "Read-only `tree` allowed.", "shell.readonly.tree")


def _classify_bat(args: list[str]) -> ShellClassification:
    if args and args[0] == "cache":
        return ShellClassification(
            False,
            "write",
            "`bat cache` mutates bat cache files and is blocked before 'execute'.",
            "shell.write.bat_write",
        )
    for a in args:
        if a == "--":
            break
        if a == "--generate-config-file" or a.startswith("--generate-config-file="):
            return ShellClassification(
                False,
                "write",
                "`bat --generate-config-file` writes a config file and is blocked before 'execute'.",
                "shell.write.bat_write",
            )
    return ShellClassification(True, "readonly", "Read-only `bat` allowed.", "shell.readonly.bat")


def _classify_date(args: list[str]) -> ShellClassification:
    for a in args:
        if a == "--":
            break
        if a == "--iso-8601" or a.startswith("--iso-8601=") or re.fullmatch(
            r"-I(?:date|hours|minutes|seconds|ns|s)?", a
        ):
            continue
        if a in ("--set", "-s") or a.startswith("--set=") or (
            a.startswith("-") and not a.startswith("--") and "s" in a[1:]
        ):
            return ShellClassification(
                False,
                "write",
                f"`date {a}` mutates the system clock and is blocked before 'execute'.",
                "shell.write.date_set",
            )
    return ShellClassification(True, "readonly", "Read-only `date` query allowed.", "shell.readonly.date")


def _classify_hostname(args: list[str]) -> ShellClassification:
    allowed_flags = {
        "-s",
        "-f",
        "-i",
        "-I",
        "-d",
        "-a",
        "-A",
        "-y",
        "--short",
        "--fqdn",
        "--long",
        "--ip-address",
        "--all-ip-addresses",
        "--domain",
        "--alias",
        "--nis",
        "--version",
        "-V",
    }
    for a in args:
        if a in allowed_flags:
            continue
        return ShellClassification(
            False,
            "write",
            f"`hostname {a}` may mutate system hostname and is blocked before 'execute'.",
            "shell.write.hostname_set",
        )
    return ShellClassification(True, "readonly", "Read-only `hostname` query allowed.", "shell.readonly.hostname")


def _classify_sed(args: list[str]) -> ShellClassification:
    # Scan ALL arguments (respecting `--`) because GNU sed accepts options such as `-i`
    # even after the script expression or input filenames (`sed 's/a/b/' -i file.py`).
    safe_long_flags = {"--quiet", "--silent", "--regexp-extended", "--expression"}
    expressions: list[str] = []
    positionals: list[str] = []
    idx = 0
    has_expr_flag = False
    after_double_dash = False
    while idx < len(args):
        tok = args[idx]
        if after_double_dash:
            positionals.append(tok)
            idx += 1
            continue
        if tok == "--":
            after_double_dash = True
            idx += 1
            continue
        if not tok.startswith("-") or tok == "-":
            positionals.append(tok)
            idx += 1
            continue
        if tok.startswith("--"):
            if tok == "--in-place" or tok.startswith("--in-place="):
                return ShellClassification(
                    False,
                    "write",
                    "`sed --in-place` edits files in place and is blocked before 'execute'.",
                    "shell.write.sed_inplace",
                )
            if tok == "--file" or tok.startswith("--file="):
                return ShellClassification(
                    False,
                    "ambiguous",
                    "`sed --file` script file cannot be statically verified as read-only.",
                    "shell.ambiguous.sed_file",
                )
            if tok == "--expression":
                if idx + 1 >= len(args):
                    return ShellClassification(
                        False, "ambiguous", "`sed --expression` missing script.", "shell.ambiguous.sed_expr"
                    )
                expressions.append(args[idx + 1])
                has_expr_flag = True
                idx += 2
                continue
            if tok.startswith("--expression="):
                expressions.append(tok.split("=", 1)[1])
                has_expr_flag = True
                idx += 1
                continue
            if tok in safe_long_flags:
                idx += 1
                continue
            return ShellClassification(
                False,
                "ambiguous",
                f"Unrecognized `sed` flag {tok!r} is denied fail-closed before 'execute'.",
                "shell.ambiguous.sed_flag",
            )

        # Short option cluster (e.g. `-n`, `-ni`, `-En`, `-e's/input/output/'`, `-f`).
        # Parse options in left-to-right order so `-e<script>` treats everything after `e`
        # as the script expression rather than mistaking `i`/`f` inside the script for flags.
        cluster = tok[1:]
        prefix = cluster
        e_attached: str | None = None
        if "e" in cluster:
            e_pos = cluster.index("e")
            prefix = cluster[:e_pos]
            e_attached = cluster[e_pos + 1 :]

        if "i" in prefix:
            return ShellClassification(
                False,
                "write",
                f"`sed {tok}` edits files in place (`-i`) and is blocked before 'execute'.",
                "shell.write.sed_inplace",
            )
        if "f" in prefix:
            return ShellClassification(
                False,
                "ambiguous",
                f"`sed {tok}` loads an external script (`-f`) and cannot be verified read-only.",
                "shell.ambiguous.sed_file",
            )
        if any(ch not in ("n", "E", "r") for ch in prefix):
            return ShellClassification(
                False,
                "ambiguous",
                f"Unsupported `sed` flag cluster {tok!r} is denied fail-closed before 'execute'.",
                "shell.ambiguous.sed_flag",
            )
        if e_attached is not None:
            if e_attached:
                expressions.append(e_attached)
                idx += 1
            else:
                if idx + 1 >= len(args):
                    return ShellClassification(
                        False, "ambiguous", "`sed -e` missing expression.", "shell.ambiguous.sed_expr"
                    )
                expressions.append(args[idx + 1])
                idx += 2
            has_expr_flag = True
            continue
        idx += 1

    if not has_expr_flag:
        if not positionals:
            return ShellClassification(False, "ambiguous", "Bare `sed` without expression.", "shell.ambiguous.sed_expr")
        expressions.append(positionals[0])

    for expr in expressions:
        if not _is_safe_readonly_sed_script(expr):
            return ShellClassification(
                False,
                "write",
                "`sed` expression is not in the provably read-only subset (`p`/`q`/`d` or pure `s///`) "
                "and is blocked before 'execute'.",
                "shell.write.sed_expr",
            )
    return ShellClassification(True, "readonly", "Read-only `sed` allowed.", "shell.readonly.sed")


def _is_safe_readonly_sed_script(script: str) -> bool:
    """Allow only provably read-only sed commands: address print/quit/delete or pure `s` without `w`/`e`."""
    commands = [part.strip() for part in re.split(r"[;\n]+", script) if part.strip()]
    if not commands:
        return False
    addr_cmd_re = re.compile(
        r"^(?:(?:\d+|\$|/(?:\\.|[^/])+/)?(?:,(?:\d+|\$|/(?:\\.|[^/])+/))?)?\s*!?\s*[pqd=l]$"
    )
    for cmd in commands:
        if addr_cmd_re.match(cmd):
            continue
        if _is_safe_sed_substitute(cmd):
            continue
        return False
    return True


def _is_safe_sed_substitute(cmd: str) -> bool:
    # Optional leading address before `s<delim>...<delim>...<delim>[flags]`.
    m = re.match(r"^(?:(?:\d+|\$|/(?:\\.|[^/])+/)?(?:,(?:\d+|\$|/(?:\\.|[^/])+/))?)?\s*s(.)(.*)$", cmd)
    if not m:
        return False
    delim = m.group(1)
    rest = m.group(2)
    if delim.isspace() or delim == "\\":
        return False
    # Locate the 2nd and 3rd unescaped delimiters to isolate trailing flags.
    seps: list[int] = []
    escaped = False
    for idx, ch in enumerate(rest):
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == delim:
            seps.append(idx)
            if len(seps) == 2:
                break
    if len(seps) != 2:
        return False
    flags = rest[seps[1] + 1 :].strip()
    return bool(re.fullmatch(r"[giIp0-9]*", flags))


def _classify_awk(cmd: str, args: list[str]) -> ShellClassification:
    for a in args:
        if a in ("-i", "--include", "-f", "--file") or a.startswith(("--include=", "--file=", "-i", "-f")):
            return ShellClassification(
                False, "write", f"`{cmd} {a}` can mutate files or load external scripts.", f"shell.write.{cmd}"
            )
    # Strip double-quoted string literals inside awk program text before checking for redirections/pipes.
    joined = " ".join(args)
    unquoted = re.sub(r'"(?:\\.|[^"\\])*"', '""', joined)
    if any(danger in unquoted for danger in ("system(", "getline", ">", "|")):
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
        if flag in ("-c", "--config-env") or flag.startswith(("-c", "--config-env=")):
            return ShellClassification(
                False,
                "write",
                "`git -c`/`--config-env` config overrides can execute hooks/aliases and are blocked before 'execute'.",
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
        mutating_cfg = {
            "-e",
            "--edit",
            "-f",
            "--file",
            "--unset",
            "--unset-all",
            "--add",
            "--replace-all",
            "--remove-section",
            "--rename-section",
            "--blob",
        }
        if any(a in mutating_cfg or a.startswith(("--file=", "-f", "-e")) for a in sub_args):
            return ShellClassification(
                False, "write", "Mutating `git config` operation is blocked before 'execute'.", "shell.write.git.config"
            )
        has_list = any(a in ("-l", "--list") for a in sub_args)
        has_get = any(a in ("--get", "--get-all", "--get-regexp") for a in sub_args)
        positionals = [a for a in sub_args if not a.startswith("-")]
        if has_list and not positionals:
            return ShellClassification(
                True, "readonly", "Read-only `git config --list` allowed.", "shell.readonly.git.config"
            )
        if has_get and len(positionals) == 1:
            return ShellClassification(
                True, "readonly", "Read-only `git config --get` query allowed.", "shell.readonly.git.config"
            )
        return ShellClassification(
            False,
            "write",
            "Mutating or ambiguous `git config` operation is blocked before 'execute'.",
            "shell.write.git.config",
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
        rest = args[1:]
        idx = 0
        while idx < len(rest):
            tok = rest[idx]
            idx += 1
            if tok in ("-X", "--method"):
                method = rest[idx].upper() if idx < len(rest) else ""
                idx += 1
                if method not in ("GET", "HEAD"):
                    return ShellClassification(
                        False,
                        "write",
                        f"Mutating `gh api -X {method}` call is blocked before 'execute'.",
                        "shell.write.gh.api",
                    )
                continue
            if tok.startswith("--method="):
                method = tok.split("=", 1)[1].upper()
                if method not in ("GET", "HEAD"):
                    return ShellClassification(
                        False,
                        "write",
                        f"Mutating `gh api {tok}` call is blocked before 'execute'.",
                        "shell.write.gh.api",
                    )
                continue
            if tok.startswith("-X") and len(tok) > 2:
                method = tok[2:].upper()
                if method not in ("GET", "HEAD"):
                    return ShellClassification(
                        False,
                        "write",
                        f"Mutating `gh api {tok}` call is blocked before 'execute'.",
                        "shell.write.gh.api",
                    )
                continue
            if (
                tok in ("-f", "-F", "--raw-field", "--field", "--input")
                or tok.startswith(("-f", "-F", "--raw-field=", "--field=", "--input="))
            ):
                return ShellClassification(
                    False,
                    "write",
                    f"Mutating `gh api {tok}` payload flag is blocked before 'execute'.",
                    "shell.write.gh.api",
                )
        return ShellClassification(True, "readonly", "Read-only `gh api` GET allowed.", "shell.readonly.gh.api")
    return ShellClassification(
        False,
        "write",
        f"Mutating or unrecognized `gh {' '.join(args[:2])}` is blocked before 'execute'.",
        "shell.write.gh",
    )
