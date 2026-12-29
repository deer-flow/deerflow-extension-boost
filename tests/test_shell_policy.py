"""Unit tests for deterministic fail-closed shell read/write classification."""

from __future__ import annotations

import pytest

from deerflow_extension_boost.shell_policy import classify_shell_command, is_shell_tool


@pytest.mark.parametrize(
    "command",
    [
        "git status",
        "git -C /repo diff --stat HEAD~1",
        "git log -n 10 --oneline",
        'git log --grep="fix & harden" -n 5',
        "git branch -a",
        "git tag -l",
        "git remote -v",
        "git config --list",
        "git config --get user.name",
        "git worktree list",
        "git stash list",
        "rg 'def evaluate_write_gate' deerflow_extension_boost/",
        "rg 'a;b' src/",
        "grep 'foo|bar' src/app.py",
        "grep '>' README.md",
        "grep '2>&1' README.md",
        "fd -e py deerflow_extension_boost/",
        "ls -la src/ && wc -l src/app.py",
        "cat README.md | head -n 20 | grep -i boost",
        "python --version",
        "python -m pip list",
        "ruff check --no-cache . && ruff format --check .",
        "python -m ruff check -n deerflow_extension_boost/",
        "uv run --no-sync ruff format --check .",
        "uv pip list",
        "find src -name '*.py' | sort | uniq",
        "sed -n '1,40p' README.md",
        "sed -e 's/foo/bar/g' README.md",
        "awk '{print $1}' README.md",
        "awk '{print $1 \" | \" $2}' README.md",
        "xxd -l 64 README.md",
        "git status && rg TODO src/ | wc -l",
        "FOO=bar timeout 10 rg 'TODO' src/",
        "npm --version",
        "pnpm list",
        "cargo fmt --check && cargo metadata",
        "go version && go env",
        "gh pr view 9940 --repo bytedance/deer-flow",
        "gh api repos/bytedance/deer-flow/pulls/9940",
        "gh api -XGET repos/bytedance/deer-flow/pulls/9940",
        "gh api --method=GET repos/bytedance/deer-flow/pulls/9940",
        "echo 'a > b' | grep '>'",
        "echo 'a && b || c ; d'",
    ],
)
def test_readonly_shell_commands_are_allowed(command: str) -> None:
    res = classify_shell_command(command)
    assert res.readonly is True, f"Expected readonly for {command!r}, got {res}"
    assert res.category == "readonly"


@pytest.mark.parametrize(
    ("command", "expected_rule_prefix"),
    [
        ("", "shell.empty_command"),
        ("   ", "shell.empty_command"),
        ("echo hacked > src/app.py", "shell.output_redirection"),
        ("cat a.py >> src/app.py", "shell.output_redirection"),
        ("git diff &> patch.txt", "shell.output_redirection"),
        ("cat $(rm -rf src)", "shell.command_substitution"),
        ("echo `touch pwned`", "shell.command_substitution"),
        ("cat <(echo hi)", "shell.process_substitution"),
        ("cat <<EOF\nhi\nEOF", "shell.heredoc"),
        ("(cd src && rm a.py)", "shell.subshell_group"),
        ("echo 'unclosed", "shell.unbalanced_quotes"),
        ("rm -rf src/app.py", "shell.write_cmd.rm"),
        ("mv a.py b.py", "shell.write_cmd.mv"),
        ("cp a.py b.py", "shell.write_cmd.cp"),
        ("touch new_file.py", "shell.write_cmd.touch"),
        ("mkdir -p tmp/x", "shell.write_cmd.mkdir"),
        ("cat a.py | tee src/b.py", "shell.write_cmd.tee"),
        ("nohup git status", "shell.unknown.nohup"),
        ("less -o out.log README.md", "shell.unknown.less"),
        ("git status && rm -f src/app.py", "shell.write_cmd.rm"),
        ("git checkout -b hack", "shell.write.git.checkout"),
        ("git reset --hard HEAD~1", "shell.write.git.reset"),
        ("git add . && git commit -m x", "shell.write.git.add"),
        ("git branch new-branch", "shell.write.git.branch_create"),
        ("git branch -D old-branch", "shell.write.git.branch"),
        ("git tag v9.9.9", "shell.write.git.tag"),
        ("git config user.name evil", "shell.write.git.config"),
        ("git config --list user.name evil", "shell.write.git.config"),
        ("git config -e", "shell.write.git.config"),
        ("git -c core.fsmonitor='touch pwn' status", "shell.write.git.config_override"),
        ("git --config-env=core.fsmonitor=EVIL status", "shell.write.git.config_override"),
        ("git --exec-path=/tmp/evil status", "shell.write.git.exec_flag"),
        ("git diff --ext-diff", "shell.write.git.exec_flag"),
        ("git show --textconv HEAD", "shell.write.git.exec_flag"),
        ("git diff --output=src/hack.patch", "shell.write.git.diff_output"),
        ("git branch -l sneaky-branch", "shell.write.git.branch_create"),
        ("rg --pre 'sh -c touch_pwn' foo src/", "shell.write.rg_pre"),
        ("rg --pre=evil.sh foo src/", "shell.write.rg_pre"),
        ("fd -e py -x rm {}", "shell.write.fd_exec"),
        ("fd --exec-batch touch {}", "shell.write.fd_exec"),
        ("bash -c 'rm -rf src/'", "shell.write_cmd.bash"),
        ("ruff check .", "shell.write.ruff_cache"),
        ("ruff check --no-cache --fix .", "shell.write.ruff_fix"),
        ("ruff check --no-cache --output-file=src/out.txt .", "shell.write.ruff_fix"),
        ("ruff format .", "shell.write.ruff_format"),
        ("pytest -q tests/test_engine.py", "shell.code_exec.pytest"),
        ("python -m pytest tests/ -k write_gate", "shell.code_exec.python_m.pytest"),
        ("python3 -m mypy deerflow_extension_boost", "shell.code_exec.python_m.mypy"),
        ("mypy deerflow_extension_boost", "shell.code_exec.mypy"),
        ("sed -i 's/foo/bar/g' src/app.py", "shell.write.sed_inplace"),
        ("sed -ni 's/old/new/' src/app.py", "shell.write.sed_inplace"),
        ("sed -n '1w output.py' src/app.py", "shell.write.sed_expr"),
        ("sed 's/a/b/w output.py' src/app.py", "shell.write.sed_expr"),
        ("sed '1e touch pwn' src/app.py", "shell.write.sed_expr"),
        ("sed -nf script.sed src/app.py", "shell.ambiguous.sed_file"),
        ("find src -name '*.pyc' -delete", "shell.write_cmd.find_mutating"),
        ("find src -exec rm {} +", "shell.write_cmd.find_mutating"),
        ("ls src | xargs rm", "shell.xargs."),
        ("sort -o src/app.py src/app.py", "shell.write_cmd.sort_output"),
        ("sort -ooutput.py src/app.py", "shell.write_cmd.sort_output"),
        ("sort -uooutput.py src/app.py", "shell.write_cmd.sort_output"),
        ("sort --compress-program=sh src/app.py", "shell.write_cmd.sort_exec"),
        ("xxd input.bin output.txt", "shell.write.xxd_output"),
        ("xxd -r dump.hex", "shell.write.xxd_revert"),
        ("awk 'BEGIN { system(\"rm -rf /\") }'", "shell.write.awk_program"),
        ("awk '{print $1 > \"out.txt\"}' README.md", "shell.write.awk_program"),
        ("tsc", "shell.write.tsc"),
        ("python -c \"open('src/a.py', 'w').write('x')\"", "shell.write.python_exec"),
        ("python3 script.py", "shell.write.python_exec"),
        ("python -m pip install requests", "shell.write.python_m.pip"),
        ("uv run rg foo src/", "shell.write.uv.run_sync"),
        ("uv run --no-sync --with evil-pkg rg foo src/", "shell.write.uv.run_sync"),
        ("uv run --no-sync pytest -q", "shell.code_exec.pytest"),
        ("uv pip install evil-pkg", "shell.write.uv.pip"),
        ("npm install evil-pkg", "shell.write.npm.install"),
        ("npm run lint", "shell.code_exec.npm.run"),
        ("pnpm test", "shell.code_exec.pnpm.test"),
        ("cargo test", "shell.code_exec.cargo.test"),
        ("cargo fmt", "shell.write.cargo.fmt"),
        ("go test ./...", "shell.code_exec.go.test"),
        ("gh pr merge 123", "shell.write.gh"),
        ("gh api -X POST repos/a/b/issues", "shell.write.gh.api"),
        ("gh api -XPOST repos/a/b/issues", "shell.write.gh.api"),
        ("gh api --method=DELETE repos/a/b/issues/1", "shell.write.gh.api"),
        ("gh api -fbody=hacked repos/a/b/issues", "shell.write.gh.api"),
        ("gh api --input=payload.json repos/a/b/issues", "shell.write.gh.api"),
        ("custom_unknown_tool --do-something", "shell.unknown."),
    ],
)
def test_mutating_or_ambiguous_shell_commands_are_blocked(command: str, expected_rule_prefix: str) -> None:
    res = classify_shell_command(command)
    assert res.readonly is False, f"Expected blocked for {command!r}, got {res}"
    assert res.matched_rule.startswith(expected_rule_prefix), (
        f"Expected rule prefix {expected_rule_prefix!r} for {command!r}, got {res.matched_rule!r}"
    )


def test_is_shell_tool() -> None:
    assert is_shell_tool("bash") is True
    assert is_shell_tool("Execute_Command") is True
    assert is_shell_tool("read_file") is False
    assert is_shell_tool("my_shell", extra_shell_tools=("my_shell",)) is True
