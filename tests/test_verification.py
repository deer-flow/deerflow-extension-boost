"""Tests for evidence-backed verification execution and git diff-scope enforcement."""

from __future__ import annotations

import asyncio
import os
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
from deerflow_extension_api import ExtensionPrincipal, ToolContext

from deerflow_extension_boost import (
    BoostEngine,
    BoostService,
    MemoryBoostStore,
    VerificationCommandError,
    build_plugin_contribution,
    collect_git_changed_files,
    evaluate_diff_scope,
    execute_verification_command,
    parse_boost_config,
    parse_verification_argv,
)


def _py_cmd(code: str) -> str:
    py = sys.executable.replace("\\", "/")
    return f'"{py}" -c {shlex.quote(code)}'


def _advance_to_verify(
    engine: BoostEngine,
    owner: str,
    thread_id: str,
    touched_areas: list[str],
    profile: str = "strict",
) -> None:
    assert engine.start(owner, thread_id, "Harden retry logic", profile).ok  # type: ignore[arg-type]
    assert engine.record_explore(owner, thread_id, "Mapped retry loop.").ok
    assert engine.advance(owner, thread_id).ok
    assert engine.record_plan(owner, thread_id, "Bound retry delay.", ["Unit tests pass"]).ok
    assert engine.advance(owner, thread_id).ok
    assert engine.record_review(owner, thread_id, "architecture", "pass", "Sound.").ok
    assert engine.record_review(owner, thread_id, "edge-cases", "pass", "Covered.").ok
    assert engine.record_review(owner, thread_id, "security", "pass", "Clean.").ok
    assert engine.advance(owner, thread_id).ok
    assert engine.record_execution(owner, thread_id, "Updated retry delay.", touched_areas).ok
    assert engine.advance(owner, thread_id).ok


def test_parse_verification_argv_blocks_shell_injection() -> None:
    argv = parse_verification_argv("pytest -q tests/test_engine.py")
    assert argv == ["pytest", "-q", "tests/test_engine.py"]

    for bad in (
        "",
        "   ",
        "pytest -q; rm -rf /",
        "pytest -q && echo pwn",
        "pytest -q | cat",
        "pytest -q > out.txt",
        "pytest $(whoami)",
        "pytest `whoami`",
        "pytest 'unterminated",
    ):
        with pytest.raises(VerificationCommandError):
            parse_verification_argv(bad)


def test_execute_verification_command_captures_exit_hash_and_redacts_secrets(tmp_path: Path) -> None:
    ev_pass = execute_verification_command(
        _py_cmd("print('ok Bearer sk-live-secret-1234567890abcdef')"),
        tmp_path,
    )
    assert ev_pass.passed is True
    assert ev_pass.exit_code == 0
    assert ev_pass.timed_out is False
    assert len(ev_pass.output_sha256) == 64
    assert "sk-live-secret-1234567890abcdef" not in ev_pass.stdout_excerpt
    assert "[REDACTED]" in ev_pass.stdout_excerpt

    ev_fail = execute_verification_command(
        _py_cmd("import sys; sys.stderr.write('boom\\n'); sys.exit(3)"),
        tmp_path,
    )
    assert ev_fail.passed is False
    assert ev_fail.exit_code == 3
    assert "boom" in ev_fail.stderr_excerpt

    ev_timeout = execute_verification_command(
        _py_cmd("import time; time.sleep(5)"),
        tmp_path,
        timeout_seconds=0.2,
    )
    assert ev_timeout.passed is False
    assert ev_timeout.timed_out is True
    assert ev_timeout.exit_code == 124


def test_evaluate_diff_scope_and_catchall_rejection() -> None:
    report = evaluate_diff_scope(
        ["src/retry.py", "docs/spec.md", "src/auth.py"],
        ["src/retry.py", "**", "*"],
        allowed_write_patterns=("docs/**", "*.md"),
    )
    assert report.matched is False
    assert report.in_scope == ("src/retry.py",)
    assert report.allowlisted == ("docs/spec.md",)
    assert report.unexpected_files == ("src/auth.py",)
    assert set(report.ignored_catchall_areas) == {"**", "*"}

    ok_report = evaluate_diff_scope(
        ["src/retry/policy.py", "tests/test_retry.py", "README.md"],
        ["src/retry/", "tests/test_*.py"],
        allowed_write_patterns=("*.md",),
    )
    assert ok_report.matched is True
    assert ok_report.unexpected_files == ()


def test_engine_requires_verified_execution_and_blocks_forged_exit_code(tmp_path: Path) -> None:
    cfg = parse_boost_config(
        {
            "default_profile": "strict",
            "workspace_root": str(tmp_path),
            "require_verified_execution": True,
        }
    )
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-ver", ["src/retry.py"])

    # Forged pass with non-zero exit_code is rejected outright
    forged = engine.record_verification(
        "alice", "thr-ver", "test", "pytest", "passed", "Fake green", exit_code=1
    )
    assert forged.ok is False
    assert forged.code == "INVALID_INPUT"

    # Self-reported pass is recorded, but completion stays blocked under require_verified_execution=True
    self_rep = engine.record_verification("alice", "thr-ver", "test", "pytest", "passed", "Claimed green")
    assert self_rep.ok is True
    blocked = engine.complete("alice", "thr-ver", "Trying to skip real run.")
    assert blocked.ok is False
    assert blocked.code == "GATE_BLOCKED"
    assert any("boost_run_verification" in s for s in blocked.next_steps)

    # Real failing run records failed verification and blocks completion
    real_fail = engine.run_verification("alice", "thr-ver", "test", _py_cmd("import sys; sys.exit(2)"))
    assert real_fail.ok is True
    assert real_fail.data is not None
    assert real_fail.data["status"] == "failed"
    assert real_fail.data["exit_code"] == 2
    assert real_fail.data["evidence_source"] == "executed"
    assert engine.complete("alice", "thr-ver").ok is False

    # Re-running the same failing command after fixing supersedes the failure? Test with same command reading a marker!
    marker = tmp_path / "pass.flag"
    check_cmd = _py_cmd("import pathlib, sys; sys.exit(0 if pathlib.Path('pass.flag').exists() else 1)")
    r_fail2 = engine.run_verification("alice", "thr-ver", "test", check_cmd)
    assert r_fail2.data is not None and r_fail2.data["status"] == "failed"

    # Rollback to execute supersedes previous failures cleanly
    assert engine.rollback("alice", "thr-ver", "execute", "Fix failing check").ok
    marker.write_text("ok", encoding="utf-8")
    assert engine.record_execution("alice", "thr-ver", "Added pass.flag.", ["src/retry.py"]).ok
    assert engine.advance("alice", "thr-ver").ok

    # Real passing run unlocks boost_complete!
    r_pass = engine.run_verification("alice", "thr-ver", "test", check_cmd)
    assert r_pass.ok is True
    assert r_pass.data is not None
    assert r_pass.data["status"] == "passed"
    assert r_pass.data["exit_code"] == 0
    assert r_pass.data["evidence_source"] == "executed"
    assert len(r_pass.data["output_sha256"]) == 64

    done = engine.complete("alice", "thr-ver", "Verified with real execution.")
    assert done.ok is True
    assert done.state is not None and done.state["status"] == "completed"


def test_real_git_diff_scope_enforcement_and_plugin_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    # Initialize a real temporary git repo
    subprocess.run(["git", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "config", "user.name", "Boost Test"], cwd=str(tmp_path), check=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "retry.py").write_text("RETRY = 1\n", encoding="utf-8")
    (tmp_path / "src" / "auth.py").write_text("AUTH = True\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)

    # Modify BOTH retry.py (in scope) and auth.py (out of scope!)
    (tmp_path / "src" / "retry.py").write_text("RETRY = 3\n", encoding="utf-8")
    (tmp_path / "src" / "auth.py").write_text("AUTH = False\n", encoding="utf-8")

    snap = collect_git_changed_files(tmp_path)
    assert snap.is_git_repo is True
    assert set(snap.files) == {"src/auth.py", "src/retry.py"}

    cfg = parse_boost_config(
        {
            "default_profile": "strict",
            "workspace_root": str(tmp_path),
            "require_verified_execution": True,
            "enforce_diff_scope": True,
        }
    )
    engine = BoostEngine(cfg, MemoryBoostStore())
    service = BoostService()
    contrib = build_plugin_contribution(engine, service)
    tools = {t.name: t for t in contrib.tools}
    tctx = ToolContext(principal=ExtensionPrincipal(user_id="alice"), settings={}, thread_id="thr-git")

    _advance_to_verify(engine, "alice", "thr-git", ["src/retry.py"])

    async def _exercise_tools() -> None:
        # Run real passing verification via plugin tool
        r_run = await tools["boost_run_verification"].handler(
            {"kind": "test", "command": _py_cmd("print('all tests passed')")},
            tctx,
        )
        assert "[OK]" in r_run.content
        assert r_run.artifact["data"]["exit_code"] == 0

        # Cannot complete before running diff scope check
        r_early = await tools["boost_complete"].handler({}, tctx)
        assert r_early.artifact["ok"] is False
        assert r_early.artifact["code"] == "GATE_BLOCKED"

        # Running diff scope check catches unexpected src/auth.py edit!
        r_scope_bad = await tools["boost_check_diff_scope"].handler({}, tctx)
        assert r_scope_bad.artifact["ok"] is False
        assert r_scope_bad.artifact["code"] == "DIFF_SCOPE_VIOLATION"
        assert "src/auth.py" in r_scope_bad.artifact["data"]["unexpected_files"]

        # Revert unintended src/auth.py edit, re-check scope, and complete cleanly!
        (tmp_path / "src" / "auth.py").write_text("AUTH = True\n", encoding="utf-8")
        r_scope_ok = await tools["boost_check_diff_scope"].handler({}, tctx)
        assert r_scope_ok.artifact["ok"] is True
        assert r_scope_ok.artifact["data"]["matched"] is True

        r_done = await tools["boost_complete"].handler({"final_summary": "Verified & scoped."}, tctx)
        assert r_done.artifact["ok"] is True
        assert r_done.artifact["status"] == "completed"

    asyncio.run(_exercise_tools())
