"""Regression tests for Issue #5: host-authorized verification, diff scope, artifact bounds, and process trees."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from deerflow_extension_api import EXTENSION_TASK_STORE_KEY, ExtensionData, ExtensionPrincipal, TaskInfo, ToolContext

from deerflow_extension_boost import (
    BoostEngine,
    BoostService,
    BoostTaskLifecycle,
    BoostWriteGateMiddleware,
    MemoryBoostStore,
    VerificationCommandError,
    VerificationEvidence,
    build_plugin_contribution,
    collect_git_changed_files,
    evaluate_diff_scope,
    execute_verification_argv,
    is_unbounded_scope_pattern,
    parse_boost_config,
    parse_verification_argv,
)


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


def test_run_verification_denies_arbitrary_gateway_exec_by_default_and_supports_host_runner(tmp_path: Path) -> None:
    # Default config exposes ZERO gateway-side command execution.
    cfg = parse_boost_config({"default_profile": "strict", "require_verified_execution": True})
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-default", ["src/retry.py"])

    denied = engine.run_verification("alice", "thr-default", "test", "unit")
    assert denied.ok is False
    assert denied.code == "EXECUTION_BOUNDARY_REQUIRED"

    # Injectable host VerificationRunner + per-(owner, thread_id) workspace_resolver enforces tenant isolation.
    seen_calls: list[tuple[str, str, str, Path | None]] = []

    class FakeSandboxRunner:
        def run(self, *, owner, thread_id, profile_name, argv, cwd, timeout_seconds, cancel_event=None):
            del argv, timeout_seconds, cancel_event
            seen_calls.append((owner, thread_id, profile_name, cwd))
            return VerificationEvidence(
                command=f"sandbox:{profile_name}",
                argv=("pytest", "-q"),
                exit_code=0,
                duration_ms=42,
                timed_out=False,
                stdout_excerpt="12 passed",
                stderr_excerpt="",
                output_sha256="a" * 64,
                cwd=str(cwd),
                executed_at="2026-12-29T00:00:00+00:00",
            )

    user_ws = tmp_path / "alice-thr-1"
    user_ws.mkdir()
    runner_engine = BoostEngine(
        cfg,
        MemoryBoostStore(),
        verification_runner=FakeSandboxRunner(),
        workspace_resolver=lambda owner, tid: tmp_path / f"{owner}-{tid}",
    )
    _advance_to_verify(runner_engine, "alice", "thr-1", ["src/retry.py"])
    res = runner_engine.run_verification("alice", "thr-1", "test", "unit")
    assert res.ok is True
    assert seen_calls == [("alice", "thr-1", "unit", user_ws)]
    assert runner_engine.complete("alice", "thr-1", "Done via host runner.").ok is True


def test_host_sandbox_observed_verification_via_tool_visible_middleware() -> None:
    cfg = parse_boost_config({"default_profile": "strict", "require_verified_execution": True})
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-obs", ["src/retry.py"])

    task_store = ExtensionData("task-obs")
    asyncio.run(
        BoostTaskLifecycle().on_task_start(
            ExtensionData("app"),
            task_store,
            TaskInfo(task_id="t1", run_id="r1", thread_id="thr-obs", kind="lead"),
        )
    )
    mw = BoostWriteGateMiddleware(engine, observational=True)
    runtime = SimpleNamespace(context={EXTENSION_TASK_STORE_KEY: task_store, "user_id": "alice"})

    # Non-verification shell commands like `git status` do NOT satisfy verified execution.
    mw.wrap_tool_call(
        SimpleNamespace(tool_call={"name": "bash", "args": {"command": "git status"}}, runtime=runtime),
        lambda _r: SimpleNamespace(status="success", content="On branch main"),
    )
    assert engine.complete("alice", "thr-obs").ok is False

    # Observed failing host-sandbox pytest records a real failure that self-report CANNOT clear!
    pytest_req = SimpleNamespace(
        tool_call={"name": "bash", "args": {"command": "pytest -q tests/test_retry.py"}},
        runtime=runtime,
    )
    mw.wrap_tool_call(
        pytest_req,
        lambda _r: SimpleNamespace(status="error", content="FAILED test_retry.py\nExit code: 1"),
    )
    engine.record_verification("alice", "thr-obs", "test", "pytest -q tests/test_retry.py", "passed", "Claimed ok")
    assert engine.complete("alice", "thr-obs").ok is False

    # Observed passing host-sandbox rerun clears the failure and unlocks completion!
    mw.wrap_tool_call(
        pytest_req,
        lambda _r: SimpleNamespace(status="success", content="5 passed in 0.2s"),
    )
    done = engine.complete("alice", "thr-obs", "Verified in host sandbox.")
    assert done.ok is True
    assert done.state is not None and done.state["status"] == "completed"


def test_self_reported_pass_cannot_supersede_executed_failure(tmp_path: Path) -> None:
    cfg = parse_boost_config(
        {
            "default_profile": "strict",
            "workspace_root": str(tmp_path),
            "require_verified_execution": True,
            "verification_profiles": {
                "fail_test": [sys.executable, "-c", "import sys; sys.exit(1)"],
                "pass_lint": [sys.executable, "-c", "print('lint ok')"],
            },
        }
    )
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-fail", ["src/retry.py"])

    # Real executed test fails, while real executed lint passes.
    r_fail = engine.run_verification("alice", "thr-fail", "test", "fail_test")
    assert r_fail.ok is True and r_fail.data is not None and r_fail.data["status"] == "failed"
    r_lint = engine.run_verification("alice", "thr-fail", "lint", "pass_lint")
    assert r_lint.ok is True and r_lint.data is not None and r_lint.data["status"] == "passed"

    # Attempting to clear the executed test failure with a self-reported pass MUST NOT work!
    failed_cmd = r_fail.data["command"]
    engine.record_verification("alice", "thr-fail", "test", failed_cmd, "passed", "Self-claimed pass")
    blocked = engine.complete("alice", "thr-fail", "Trying to bypass failed test.")
    assert blocked.ok is False
    assert blocked.code == "GATE_BLOCKED"
    assert any("Resolve failed verification checks" in s for s in blocked.next_steps)


def test_execute_verification_argv_redacts_secrets_scrubs_env_and_kills_process_tree(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-must-be-scrubbed-1234567890")
    ev_pass = execute_verification_argv(
        [
            sys.executable,
            "-c",
            "import os; assert 'OPENAI_API_KEY' not in os.environ; "
            "print('ok Bearer sk-live-secret-1234567890abcdef')",
        ],
        tmp_path,
    )
    assert ev_pass.passed is True
    assert ev_pass.exit_code == 0
    assert "sk-live-secret-1234567890abcdef" not in ev_pass.stdout_excerpt
    assert "[REDACTED]" in ev_pass.stdout_excerpt

    # Descendant process-tree termination on timeout: grandchild tries to write marker after 0.7s.
    marker = tmp_path / "grandchild_escaped.txt"
    parent_script = (
        "import subprocess, sys, time; "
        "subprocess.Popen([sys.executable, '-c', "
        f"\"import pathlib, time; time.sleep(0.7); pathlib.Path({str(marker)!r}).write_text('escaped')\"]); "
        "time.sleep(5)"
    )
    ev_timeout = execute_verification_argv([sys.executable, "-c", parent_script], tmp_path, timeout_seconds=0.25)
    assert ev_timeout.passed is False
    assert ev_timeout.timed_out is True
    assert ev_timeout.exit_code == 124
    time.sleep(0.95)
    assert not marker.exists(), "Grandchild process survived timeout and wrote workspace file!"


def test_cancelled_verification_does_not_mutate_session_state(tmp_path: Path) -> None:
    cfg = parse_boost_config(
        {
            "default_profile": "strict",
            "workspace_root": str(tmp_path),
            "require_verified_execution": True,
            "verification_profiles": {
                "slow": [sys.executable, "-c", "import time; time.sleep(5)"],
            },
        }
    )
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-cancel", ["src/retry.py"])

    cancel_event = threading.Event()
    timer = threading.Timer(0.2, cancel_event.set)
    timer.start()
    try:
        res = engine.run_verification(
            "alice",
            "thr-cancel",
            "test",
            "slow",
            timeout_seconds=5.0,
            cancel_event=cancel_event,
        )
    finally:
        timer.cancel()

    assert res.ok is False
    assert res.code == "VERIFICATION_CANCELLED"
    state, _ = engine.get_state("alice", "thr-cancel")
    assert state is not None
    assert state["verifications"] == []


def test_unbounded_scope_patterns_and_64kib_artifact_bound(tmp_path: Path) -> None:
    for unbounded in ("", ".", "./", "/", "*", "**", "**/*", "*/*", "/*/", "./**", "**/*.py", "*.*", "*.py", "../src"):
        assert is_unbounded_scope_pattern(unbounded) is True, f"Expected unbounded for {unbounded!r}"
    for bounded in ("src/retry.py", "src/retry/", "tests/test_*.py", "deerflow_extension_boost/*.py"):
        assert is_unbounded_scope_pattern(bounded) is False, f"Expected bounded for {bounded!r}"

    # 3,000 changed files must serialize well under DeerFlow's 64 KiB tool-output limit!
    cfg = parse_boost_config({"default_profile": "strict", "enforce_diff_scope": True})
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-3k", ["src/"])

    files_3k = [f"src/module_{i // 100}/component_service_{i:04d}.py" for i in range(3000)]
    res = engine.check_diff_scope("alice", "thr-3k", changed_files=files_3k)
    assert res.ok is True
    assert res.data is not None
    assert res.data["checked_count"] == 3000
    assert res.data["truncated"] is True
    assert len(res.data["checked_files"]) == 50

    serialized_bytes = len(json.dumps(res.to_payload(), ensure_ascii=False).encode("utf-8"))
    assert serialized_bytes < 16 * 1024, f"Artifact unexpectedly large: {serialized_bytes} bytes"


def test_real_git_diff_scope_revalidated_at_completion_and_plugin_tools(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    subprocess.run(["git", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "config", "user.name", "Boost Test"], cwd=str(tmp_path), check=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "retry.py").write_text("RETRY = 1\n", encoding="utf-8")
    (tmp_path / "src" / "auth.py").write_text("AUTH = True\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)

    # Modify only in-scope retry.py initially.
    (tmp_path / "src" / "retry.py").write_text("RETRY = 3\n", encoding="utf-8")
    snap = collect_git_changed_files(tmp_path)
    assert snap.is_git_repo is True
    assert snap.head_commit is not None and len(snap.head_commit) == 40
    assert len(snap.snapshot_sha256) == 64

    cfg = parse_boost_config(
        {
            "default_profile": "strict",
            "workspace_root": str(tmp_path),
            "require_verified_execution": True,
            "enforce_diff_scope": True,
            "verification_profiles": {
                "unit": [sys.executable, "-c", "print('all tests passed')"],
            },
        }
    )
    engine = BoostEngine(cfg, MemoryBoostStore())
    service = BoostService()
    contrib = build_plugin_contribution(engine, service)
    tools = {t.name: t for t in contrib.tools}
    tctx = ToolContext(principal=ExtensionPrincipal(user_id="alice"), settings={}, thread_id="thr-git")

    _advance_to_verify(engine, "alice", "thr-git", ["src/retry.py"])

    async def _exercise_tools() -> None:
        r_run = await tools["boost_run_verification"].handler({"kind": "test", "profile": "unit"}, tctx)
        assert "[OK]" in r_run.content
        assert r_run.artifact["data"]["exit_code"] == 0

        r_scope_ok = await tools["boost_check_diff_scope"].handler({}, tctx)
        assert r_scope_ok.artifact["ok"] is True

        # NOW mutate an out-of-scope file AFTER boost_check_diff_scope passed!
        (tmp_path / "src" / "auth.py").write_text("AUTH = False\n", encoding="utf-8")

        # boost_complete MUST revalidate the live Git snapshot and BLOCK!
        r_stale_complete = await tools["boost_complete"].handler({"final_summary": "Sneaky edit"}, tctx)
        assert r_stale_complete.artifact["ok"] is False
        assert r_stale_complete.artifact["code"] == "GATE_BLOCKED"

        # Revert unintended src/auth.py edit and complete cleanly!
        (tmp_path / "src" / "auth.py").write_text("AUTH = True\n", encoding="utf-8")
        r_done = await tools["boost_complete"].handler({"final_summary": "Verified & scoped."}, tctx)
        assert r_done.artifact["ok"] is True
        assert r_done.artifact["status"] == "completed"

    asyncio.run(_exercise_tools())


def test_evaluate_diff_scope_catchall_rejection() -> None:
    report = evaluate_diff_scope(
        ["src/retry.py", "docs/spec.md", "src/auth.py"],
        ["src/retry.py", "**/*", "**/*.py", "*/*"],
        allowed_write_patterns=("docs/**", "*.md"),
    )
    assert report.matched is False
    assert report.unexpected_files == ("src/auth.py",)
    assert set(report.ignored_catchall_areas) == {"**/*", "**/*.py", "*/*"}
