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


def test_info_probes_and_unverified_or_negative_outcomes_cannot_pass_observed_gate() -> None:
    from deerflow_extension_boost import extract_observed_tool_outcome, infer_verification_kind

    for probe in (
        "pytest --version",
        "python -m pytest --version",
        "pytest --collect-only -q",
        "pytest --co",
        "ruff --version",
        "ruff rule E501",
        "mypy --help",
        "tsc --version",
        "cargo test --no-run",
        "pytest || true",
    ):
        assert infer_verification_kind(probe) is None, f"Probe {probe!r} must not count as verification"

    assert infer_verification_kind("pytest -v tests/test_engine.py") == "test"
    assert infer_verification_kind("python -m pytest -q tests/") == "test"

    # Negative exit codes and JSON failures must be parsed as failed, never exit_code=0.
    passed_neg, code_neg, _ = extract_observed_tool_outcome("killed: returncode=-9")
    assert passed_neg is False and code_neg == -9

    passed_json_fail, code_json_fail, _ = extract_observed_tool_outcome('{"exit_code": 1, "stdout": "FAILED"}')
    assert passed_json_fail is False and code_json_fail == 1

    # Unstructured plain string without exit metadata must return passed=None (unknown, fail-closed).
    passed_unknown, code_unknown, _ = extract_observed_tool_outcome("some output without exit metadata")
    assert passed_unknown is None and code_unknown is None

    # Explicit JSON exit_code=0 passes cleanly.
    passed_json_ok, code_json_ok, _ = extract_observed_tool_outcome('{"exit_code": 0, "stdout": "5 passed"}')
    assert passed_json_ok is True and code_json_ok == 0


def test_base_ref_preserved_across_verification_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    subprocess.run(["git", "init"], cwd=str(tmp_path), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "config", "user.name", "Boost Test"], cwd=str(tmp_path), check=True)
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "retry.py").write_text("R = 1\n", encoding="utf-8")
    (tmp_path / "src" / "auth.py").write_text("A = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "commit", "-m", "base"], cwd=str(tmp_path), check=True, capture_output=True)
    base_sha = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=str(tmp_path), check=True, capture_output=True, text=True
    ).stdout.strip()

    # Commit an out-of-scope edit to src/auth.py so working tree is clean!
    (tmp_path / "src" / "auth.py").write_text("A = 2\n", encoding="utf-8")
    subprocess.run(["git", "add", "src/auth.py"], cwd=str(tmp_path), check=True)
    subprocess.run(["git", "commit", "-m", "out-of-scope"], cwd=str(tmp_path), check=True, capture_output=True)

    cfg = parse_boost_config(
        {
            "default_profile": "strict",
            "workspace_root": str(tmp_path),
            "require_verified_execution": True,
            "enforce_diff_scope": True,
            "verification_profiles": {"unit": [sys.executable, "-c", "print('ok')"]},
        }
    )
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-base", ["src/retry.py"])

    # Initial check with base_ref catches committed out-of-scope src/auth.py.
    r_scope = engine.check_diff_scope("alice", "thr-base", base_ref=base_sha)
    assert r_scope.ok is False and r_scope.code == "DIFF_SCOPE_VIOLATION"

    # Running verification invalidates diff_scope_check, but MUST preserve base_ref!
    assert engine.run_verification("alice", "thr-base", "test", "unit").ok is True

    # Completion revalidates with preserved base_ref and STILL blocks!
    r_comp = engine.complete("alice", "thr-base", "Trying to bypass base_ref.")
    assert r_comp.ok is False and r_comp.code == "GATE_BLOCKED"


def test_checked_cwd_override_preserved_for_completion_revalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    # Configured workspace_root is a NON-git parent directory; actual repo lives in sub_repo!
    sub_repo = tmp_path / "sub_repo"
    sub_repo.mkdir()
    subprocess.run(["git", "init"], cwd=str(sub_repo), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(sub_repo), check=True)
    subprocess.run(["git", "config", "user.name", "Boost Test"], cwd=str(sub_repo), check=True)
    (sub_repo / "src").mkdir()
    (sub_repo / "src" / "retry.py").write_text("R = 1\n", encoding="utf-8")
    (sub_repo / "src" / "other.py").write_text("O = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=str(sub_repo), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(sub_repo), check=True, capture_output=True)
    (sub_repo / "src" / "retry.py").write_text("R = 2\n", encoding="utf-8")

    cfg = parse_boost_config(
        {
            "default_profile": "strict",
            "workspace_root": str(tmp_path),
            "require_verified_execution": True,
            "enforce_diff_scope": True,
            "verification_profiles": {"unit": [sys.executable, "-c", "print('ok')"]},
        }
    )
    engine = BoostEngine(cfg, MemoryBoostStore())
    _advance_to_verify(engine, "alice", "thr-cwd", ["src/retry.py"])

    # Check scope against sub_repo (override cwd), then run verification (invalidates diff_scope_check).
    assert engine.check_diff_scope("alice", "thr-cwd", cwd=sub_repo).ok is True
    assert engine.run_verification("alice", "thr-cwd", "test", "unit", cwd=sub_repo).ok is True

    # Post-check out-of-scope edit in sub_repo is caught at complete() using preserved sub_repo cwd!
    (sub_repo / "src" / "other.py").write_text("O = 2\n", encoding="utf-8")
    r_blocked = engine.complete("alice", "thr-cwd", "Sneaky edit in sub_repo.")
    assert r_blocked.ok is False and r_blocked.code == "GATE_BLOCKED"

    # Revert out-of-scope edit -> complete() revalidates sub_repo (not non-git tmp_path!) and succeeds!
    (sub_repo / "src" / "other.py").write_text("O = 1\n", encoding="utf-8")
    r_ok = engine.complete("alice", "thr-cwd", "Verified in sub_repo.")
    assert r_ok.ok is True and r_ok.state is not None and r_ok.state["status"] == "completed"


def test_execute_verification_command_preserves_empty_arguments(tmp_path: Path) -> None:
    from deerflow_extension_boost import execute_verification_command

    py = sys.executable.replace("\\", "/")
    expr = "import sys; assert sys.argv[1:] == ['', 'tail'], sys.argv[1:]; print('empty-arg-ok')"
    cmd = f'"{py}" -c "{expr}" "" tail'
    ev = execute_verification_command(cmd, tmp_path)
    assert ev.passed is True, f"Expected empty arg preserved, got: {ev}"
    assert "empty-arg-ok" in ev.stdout_excerpt


def test_deprecated_command_arg_timeout_alignment_and_critic_artifact_bound() -> None:
    from deerflow_extension_api import ExtensionRuntimeDeps, ModelInvocationResult

    from deerflow_extension_boost import ConfigValidationError

    with pytest.raises(ConfigValidationError, match="between 1 and 25"):
        parse_boost_config({"verification_timeout_seconds": 120})

    engine = BoostEngine(parse_boost_config({"default_profile": "standard"}), MemoryBoostStore())
    service = BoostService()
    contrib = build_plugin_contribution(engine, service)
    tools = {t.name: t for t in contrib.tools}
    tctx = ToolContext(principal=ExtensionPrincipal(user_id="alice"), settings={}, thread_id="thr-mig")

    class VerboseInvoker:
        async def invoke(self, request):
            del request
            return ModelInvocationResult(
                content="",
                structured_output={
                    "status": "pass",
                    "summary": "S" * 1800,
                    "recommendations": ["R" * 280 for _ in range(5)],
                },
                resolved_model="verbose-critic",
            )

    async def _run() -> None:
        # Deprecated `command` argument returns clear migration error instead of raw schema failure.
        r_dep = await tools["boost_run_verification"].handler({"kind": "test", "command": "pytest"}, tctx)
        assert r_dep.artifact["ok"] is False
        assert r_dep.artifact["code"] == "DEPRECATED_ARGUMENT"

        # Critic review caps perspectives to 6 and bounds artifact under 48 KiB.
        await service.start(ExtensionRuntimeDeps(model_invoker=VerboseInvoker()))
        await tools["boost_start"].handler({"goal": "Test critic cap"}, tctx)
        await tools["boost_record_explore"].handler({"note": "Explored."}, tctx)
        await tools["boost_advance"].handler({}, tctx)
        await tools["boost_record_plan"].handler({"plan_summary": "Plan.", "acceptance_criteria": ["AC1"]}, tctx)
        await tools["boost_advance"].handler({}, tctx)
        many_perspectives = [f"lens-{i}" for i in range(15)]
        r_crit = await tools["boost_run_critic_review"].handler({"perspectives": many_perspectives}, tctx)
        assert len(r_crit.artifact["succeeded"]) == 6
        assert len(json.dumps(r_crit.artifact, ensure_ascii=False).encode("utf-8")) <= 48 * 1024

        r_st = await tools["boost_status"].handler({}, tctx)
        assert len(json.dumps(r_st.artifact, ensure_ascii=False).encode("utf-8")) <= 48 * 1024

    asyncio.run(_run())
