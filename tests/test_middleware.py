"""Tests for DeerFlow TOOL_VISIBLE write-gate middleware and task lifecycle binding."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from deerflow_extension_api import EXTENSION_TASK_STORE_KEY, ExtensionData, TaskInfo

from deerflow_extension_boost import (
    BoostEngine,
    BoostGateError,
    BoostGuardrailProvider,
    BoostTaskLifecycle,
    BoostWriteGateMiddleware,
    MemoryBoostStore,
    clear_active_engine,
    parse_boost_config,
)


def _make_request(
    task_store: ExtensionData,
    tool_name: str,
    args: dict,
    *,
    user_id: str = "alice",
) -> SimpleNamespace:
    runtime = SimpleNamespace(context={EXTENSION_TASK_STORE_KEY: task_store, "user_id": user_id})
    return SimpleNamespace(tool_call={"name": tool_name, "args": args}, runtime=runtime)


def _setup_plan_phase(enforcement: str) -> tuple[BoostEngine, BoostWriteGateMiddleware, ExtensionData]:
    engine = BoostEngine(
        parse_boost_config({"enforcement": enforcement}),
        MemoryBoostStore(),
        workspace_root="D:/repo",
    )
    engine.start("alice", "thread-A", "Refactor billing")
    engine.record_explore("alice", "thread-A", "Found duplicate charge risk.")
    engine.advance("alice", "thread-A")  # now in plan

    app_store = ExtensionData("app")
    task_store = ExtensionData("task-1")
    lifecycle = BoostTaskLifecycle()
    asyncio.run(
        lifecycle.on_task_start(
            app_store,
            task_store,
            TaskInfo(
                task_id="task-1",
                run_id="run-1",
                thread_id="thread-A",
                kind="lead",
            ),
        )
    )
    return engine, BoostWriteGateMiddleware(engine), task_store


def test_middleware_blocks_source_writes_allows_docs_and_isolates_threads() -> None:
    engine, mw, task_store = _setup_plan_phase("block")

    # Read tools always pass
    read_req = _make_request(task_store, "read_file", {"file_path": "D:/repo/src/a.py"})
    assert mw.wrap_tool_call(read_req, lambda r: "ok") == "ok"

    # Allowlisted docs pass during plan phase
    doc_req = _make_request(task_store, "write_file", {"file_path": "D:/repo/docs/plan.md"})
    assert mw.wrap_tool_call(doc_req, lambda r: "doc") == "doc"

    # Source writes blocked during plan phase (sync and async)
    src_req = _make_request(task_store, "str_replace", {"file_path": "D:/repo/src/billing.py"})
    with pytest.raises(BoostGateError):
        mw.wrap_tool_call(src_req, lambda r: "bad")

    async def _async_handler(_req):
        return "bad"

    with pytest.raises(BoostGateError):
        asyncio.run(
            mw.awrap_tool_call(
                _make_request(task_store, "write_file", {"path": "D:/repo/src/billing.py"}),
                _async_handler,
            )
        )

    # Another thread for the same user is unaffected
    other_store = ExtensionData("task-2")
    asyncio.run(
        BoostTaskLifecycle().on_task_start(
            ExtensionData("app"),
            other_store,
            TaskInfo(
                task_id="task-2",
                run_id="run-2",
                thread_id="thread-B",
                kind="lead",
            ),
        )
    )
    other_req = _make_request(other_store, "write_file", {"file_path": "D:/repo/src/billing.py"})
    assert mw.wrap_tool_call(other_req, lambda r: "allowed") == "allowed"

    # Advance thread-A to execute -> source writes now pass
    engine.record_plan("alice", "thread-A", "Add idempotency key.", ["No double charge"])
    engine.advance("alice", "thread-A")
    engine.record_review("alice", "thread-A", "architecture", "pass", "Good.")
    engine.record_review("alice", "thread-A", "security", "pass", "Good.")
    engine.advance("alice", "thread-A")
    exec_req = _make_request(task_store, "str_replace", {"file_path": "D:/repo/src/billing.py"})
    assert mw.wrap_tool_call(exec_req, lambda r: "written") == "written"


def test_middleware_warn_and_off_modes() -> None:
    _engine_w, mw_warn, store_w = _setup_plan_phase("warn")
    warn_req = _make_request(store_w, "edit_file", {"file_path": "src/a.py"})
    assert mw_warn.wrap_tool_call(warn_req, lambda r: "warned") == "warned"

    _engine_o, mw_off, store_o = _setup_plan_phase("off")
    off_req = _make_request(store_o, "edit_file", {"file_path": "src/a.py"})
    assert mw_off.wrap_tool_call(off_req, lambda r: "bypassed") == "bypassed"


def test_observational_middleware_and_guardrail_provider() -> None:
    engine, _mw, store = _setup_plan_phase("block")

    # Observational mode (used inside DeerFlow IsolatedMiddleware) never breaks downstream handler
    obs_mw = BoostWriteGateMiddleware(engine, observational=True)
    req = _make_request(store, "write_file", {"file_path": "D:/repo/src/billing.py"})
    assert obs_mw.wrap_tool_call(req, lambda r: "observed") == "observed"

    # GuardrailProvider enforces hard fail-closed blocking for DeerFlow GuardrailMiddleware
    provider = BoostGuardrailProvider(engine)
    denied = provider.evaluate(
        SimpleNamespace(
            tool_name="write_file",
            tool_input={"file_path": "D:/repo/src/billing.py"},
            user_id="alice",
            thread_id="thread-A",
        )
    )
    assert denied.allow is False
    assert denied.reasons and denied.reasons[0].code == "boost.write_gate.blocked"

    allowed_doc = asyncio.run(
        provider.aevaluate(
            SimpleNamespace(
                tool_name="write_file",
                tool_input={"file_path": "D:/repo/docs/plan.md"},
                user_id="alice",
                thread_id="thread-A",
            )
        )
    )
    assert allowed_doc.allow is True


def test_guardrail_provider_fail_closed_missing_context_subagent_and_extra_tools() -> None:
    clear_active_engine()
    unbound = BoostGuardrailProvider()

    # Missing engine denies protected write tools, allows read tools
    denied_no_engine = unbound.evaluate(
        SimpleNamespace(
            tool_name="write_file",
            tool_input={"file_path": "src/a.py"},
            user_id="alice",
            thread_id="thread-A",
            is_subagent=False,
        )
    )
    assert denied_no_engine.allow is False
    assert denied_no_engine.reasons[0].code == "boost.write_gate.missing_engine"

    read_no_engine = unbound.evaluate(
        SimpleNamespace(
            tool_name="read_file",
            tool_input={"file_path": "src/a.py"},
            user_id="alice",
            thread_id="thread-A",
            is_subagent=False,
        )
    )
    assert read_no_engine.allow is True

    # Missing thread_id denies protected write tools; non-participating thread passes
    store = MemoryBoostStore()
    engine = BoostEngine(
        parse_boost_config({"enforcement": "block", "extra_gated_tools": ["bash"]}),
        store,
        workspace_root="D:/repo",
    )
    engine.start("alice", "thread-A", "Harden auth")
    provider = BoostGuardrailProvider(engine)

    denied_no_thread = provider.evaluate(
        SimpleNamespace(
            tool_name="write_file",
            tool_input={"file_path": "D:/repo/src/a.py"},
            user_id="alice",
            thread_id=None,
            is_subagent=True,
        )
    )
    assert denied_no_thread.allow is False
    assert denied_no_thread.reasons[0].code == "boost.write_gate.missing_thread_id"

    non_participating = provider.evaluate(
        SimpleNamespace(
            tool_name="write_file",
            tool_input={"file_path": "D:/repo/src/a.py"},
            user_id="alice",
            thread_id="thread-no-boost",
            is_subagent=False,
        )
    )
    assert non_participating.allow is True

    # Subagent + extra_gated_tools blocked during explore
    sub_shell_denied = provider.evaluate(
        SimpleNamespace(
            tool_name="bash",
            tool_input={"command": "echo hi > src/a.py"},
            user_id="alice",
            thread_id="thread-A",
            is_subagent=True,
        )
    )
    assert sub_shell_denied.allow is False
    assert sub_shell_denied.reasons[0].code == "boost.write_gate.blocked"
    assert sub_shell_denied.metadata["is_subagent"] is True

    # Corrupted Boost state fails closed in block mode
    store.put_raw_for_test("alice", "thread-corrupt", "{bad-json")
    corrupt_denied = provider.evaluate(
        SimpleNamespace(
            tool_name="write_file",
            tool_input={"file_path": "D:/repo/src/a.py"},
            user_id="alice",
            thread_id="thread-corrupt",
            is_subagent=False,
        )
    )
    assert corrupt_denied.allow is False
    assert corrupt_denied.reasons[0].code == "boost.write_gate.blocked"


def test_guardrail_provider_smart_and_block_all_shell_write_gate() -> None:
    store = MemoryBoostStore()
    engine = BoostEngine(
        parse_boost_config({"enforcement": "block", "shell_write_gate": "smart"}),
        store,
        workspace_root="D:/repo",
    )
    engine.start("alice", "thread-shell", "Audit retry backoff")
    provider = BoostGuardrailProvider(engine)

    # Read-only shell exploration is allowed during explore
    ro = provider.evaluate(
        SimpleNamespace(
            tool_name="bash",
            tool_input={"command": "git status && rg 'retry' src/"},
            user_id="alice",
            thread_id="thread-shell",
            is_subagent=False,
        )
    )
    assert ro.allow is True

    # Mutating shell redirect is blocked with boost.write_gate.shell_blocked (lead & subagent)
    mut = provider.evaluate(
        SimpleNamespace(
            tool_name="bash",
            tool_input={"command": "echo hacked > src/retry.py"},
            user_id="alice",
            thread_id="thread-shell",
            is_subagent=True,
        )
    )
    assert mut.allow is False
    assert mut.reasons[0].code == "boost.write_gate.shell_blocked"
    assert "shell.output_redirection" in mut.reasons[0].message

    # Missing command payload fails closed
    empty_cmd = provider.evaluate(
        SimpleNamespace(
            tool_name="execute_command",
            tool_input={},
            user_id="alice",
            thread_id="thread-shell",
            is_subagent=False,
        )
    )
    assert empty_cmd.allow is False
    assert empty_cmd.reasons[0].code == "boost.write_gate.shell_blocked"

    # Missing thread_id on shell tool fails closed when shell_write_gate is enabled
    no_thread = provider.evaluate(
        SimpleNamespace(
            tool_name="bash",
            tool_input={"command": "git status"},
            user_id="alice",
            thread_id=None,
            is_subagent=False,
        )
    )
    assert no_thread.allow is False
    assert no_thread.reasons[0].code == "boost.write_gate.missing_thread_id"

    # Non-Boost thread can still run mutating shell commands untouched
    non_boost = provider.evaluate(
        SimpleNamespace(
            tool_name="bash",
            tool_input={"command": "rm -f tmp.txt"},
            user_id="alice",
            thread_id="thread-other",
            is_subagent=False,
        )
    )
    assert non_boost.allow is True

    # Once advanced to execute, mutating shell commands are unblocked
    engine.record_explore("alice", "thread-shell", "Checked retry loop.")
    engine.advance("alice", "thread-shell")
    engine.record_plan("alice", "thread-shell", "Cap delay.", ["Unit tests pass"])
    engine.advance("alice", "thread-shell")
    engine.record_review("alice", "thread-shell", "architecture", "pass", "Clean.")
    engine.record_review("alice", "thread-shell", "security", "pass", "Safe.")
    engine.advance("alice", "thread-shell")
    after_exec = provider.evaluate(
        SimpleNamespace(
            tool_name="bash",
            tool_input={"command": "sed -i 's/a/b/' src/retry.py"},
            user_id="alice",
            thread_id="thread-shell",
            is_subagent=False,
        )
    )
    assert after_exec.allow is True

    # block_all mode blocks even read-only shell commands during explore
    strict_engine = BoostEngine(
        parse_boost_config({"enforcement": "block", "shell_write_gate": "block_all"}),
        MemoryBoostStore(),
    )
    strict_engine.start("alice", "thread-all", "Strict lock")
    strict_provider = BoostGuardrailProvider(strict_engine)
    ro_blocked = strict_provider.evaluate(
        SimpleNamespace(
            tool_name="bash",
            tool_input={"command": "git status"},
            user_id="alice",
            thread_id="thread-all",
            is_subagent=False,
        )
    )
    assert ro_blocked.allow is False
    assert ro_blocked.reasons[0].code == "boost.write_gate.shell_blocked"


def test_guardrail_provider_overrides_preserve_active_session_store_and_precedence() -> None:
    from deerflow_extension_boost import register_active_engine

    # Plugin registers an active engine with default shell_write_gate="off".
    active_engine = BoostEngine(
        parse_boost_config({"enforcement": "block", "shell_write_gate": "off"}),
        MemoryBoostStore(),
        workspace_root="D:/repo",
    )
    active_engine.start("alice", "thread-shared", "Protect shared store")
    register_active_engine(active_engine)
    try:
        # Provider constructed ONLY with shell_write_gate="smart" (no storage_path)
        # MUST share active_engine's live store, NOT create an empty MemoryBoostStore!
        provider = BoostGuardrailProvider(shell_write_gate="smart")

        mut_shell = provider.evaluate(
            SimpleNamespace(
                tool_name="bash",
                tool_input={"command": "echo pwn > src/a.py"},
                user_id="alice",
                thread_id="thread-shared",
                is_subagent=False,
            )
        )
        assert mut_shell.allow is False
        assert mut_shell.reasons[0].code == "boost.write_gate.shell_blocked"

        src_write = provider.evaluate(
            SimpleNamespace(
                tool_name="write_file",
                tool_input={"file_path": "D:/repo/src/a.py"},
                user_id="alice",
                thread_id="thread-shared",
                is_subagent=False,
            )
        )
        assert src_write.allow is False
        assert src_write.reasons[0].code == "boost.write_gate.blocked"

        ro_shell = provider.evaluate(
            SimpleNamespace(
                tool_name="bash",
                tool_input={"command": "git status"},
                user_id="alice",
                thread_id="thread-shared",
                is_subagent=False,
            )
        )
        assert ro_shell.allow is True

        # Precedence: legacy extra_gated_tools=["bash"] + shell_write_gate="smart" keeps blanket block (strictest wins).
        strict_precedence = BoostGuardrailProvider(shell_write_gate="smart", extra_gated_tools=["bash"])
        ro_blanket = strict_precedence.evaluate(
            SimpleNamespace(
                tool_name="bash",
                tool_input={"command": "git status"},
                user_id="alice",
                thread_id="thread-shared",
                is_subagent=False,
            )
        )
        assert ro_blanket.allow is False
        assert ro_blanket.reasons[0].code == "boost.write_gate.blocked"
    finally:
        clear_active_engine()
