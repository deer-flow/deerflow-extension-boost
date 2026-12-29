"""DeerFlow TOOL_VISIBLE middleware, task lifecycle binder, and GuardrailProvider."""

from __future__ import annotations

import logging
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from threading import Lock
from typing import Any

from deerflow_extension_api import (
    AgentBuildContext,
    AgentScope,
    ExtensionData,
    MiddlewarePlacement,
    Placement,
    TaskInfo,
    TaskOutcome,
    task_store_from_runtime,
)

from deerflow_extension_boost.config import EnforcementMode, ShellWriteGateMode, parse_boost_config
from deerflow_extension_boost.engine import BoostEngine, WriteGateDecision, is_gated_write_tool
from deerflow_extension_boost.shell_policy import is_shell_tool
from deerflow_extension_boost.storage import SqliteBoostStore
from deerflow_extension_boost.verification import extract_observed_tool_outcome, infer_verification_kind

try:
    from langchain.agents.middleware import AgentMiddleware as _BaseMiddleware  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - optional when running lightweight unit tests
    class _BaseMiddleware:  # type: ignore[no-redef]
        """Minimal structural base when LangChain is not installed in test env."""


logger = logging.getLogger(__name__)

_PATCH_PATH_RE = re.compile(r"^(?:\+\+\+\s+b/|\*\*\*\s+(?:Update|Add|Delete)\s+File:\s+)(.+)$", re.MULTILINE)
_DIRECT_PATH_KEYS = ("file_path", "filePath", "path", "target_file", "targetFile", "filename")
_SHELL_COMMAND_KEYS = ("command", "cmd", "command_line", "commandLine", "script", "input")

_ACTIVE_ENGINE_LOCK = Lock()
_ACTIVE_ENGINE: BoostEngine | None = None


def register_active_engine(engine: BoostEngine) -> None:
    """Register the process-active BoostEngine so BoostGuardrailProvider can share it."""
    global _ACTIVE_ENGINE
    with _ACTIVE_ENGINE_LOCK:
        _ACTIVE_ENGINE = engine


def get_active_engine() -> BoostEngine | None:
    """Return the process-active BoostEngine registered by `install()`, if any."""
    with _ACTIVE_ENGINE_LOCK:
        return _ACTIVE_ENGINE


def clear_active_engine() -> None:
    """Clear the process-active BoostEngine reference (primarily for test isolation)."""
    global _ACTIVE_ENGINE
    with _ACTIVE_ENGINE_LOCK:
        _ACTIVE_ENGINE = None


class BoostGateError(PermissionError):
    """Raised when Boost write-gate middleware blocks a premature source edit."""

    def __init__(self, decision: WriteGateDecision) -> None:
        super().__init__(decision.reason or "[deerflow-boost] Operation blocked by Boost write gate.")
        self.decision = decision


@dataclass(frozen=True, slots=True)
class BoostTaskBinding:
    """Owner + thread identity captured for the active DeerFlow task."""

    owner: str
    thread_id: str


@dataclass(slots=True)
class BoostGuardrailReason:
    """Structural reason compatible with DeerFlow's `GuardrailReason`."""

    code: str
    message: str = ""


@dataclass(slots=True)
class BoostGuardrailDecision:
    """Structural allow/deny verdict compatible with DeerFlow's `GuardrailDecision`."""

    allow: bool
    reasons: list[BoostGuardrailReason] = field(default_factory=list)
    policy_id: str | None = "community.boost.write_gate"
    metadata: dict[str, Any] = field(default_factory=dict)


def extract_tool_call_details(request: Any) -> tuple[str, str | None]:
    """Extract `(tool_name, target_file_path)` from a DeerFlow/LangGraph ToolCallRequest."""
    tool_call = getattr(request, "tool_call", None)
    if isinstance(tool_call, Mapping):
        name = str(tool_call.get("name", "") or "")
        args = tool_call.get("args")
    else:
        name = str(getattr(request, "tool_name", "") or getattr(request, "name", "") or "")
        args = getattr(request, "args", None)

    file_path = extract_target_file_path(args if isinstance(args, Mapping) else None)
    return name, file_path


def extract_target_file_path(args: Mapping[str, Any] | None) -> str | None:
    if not args:
        return None
    for key in _DIRECT_PATH_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for patch_key in ("patch", "patch_text", "diff"):
        patch_val = args.get(patch_key)
        if isinstance(patch_val, str):
            match = _PATCH_PATH_RE.search(patch_val)
            if match:
                return match.group(1).strip()
    return None


def extract_shell_command(args: Mapping[str, Any] | None) -> str | None:
    """Extract a shell command string from a tool call argument mapping, if present."""
    if not args:
        return None
    for key in _SHELL_COMMAND_KEYS:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _resolve_scope(request: Any) -> tuple[str, str] | None:
    """Resolve `(owner, thread_id)` from runtime context, configurable, and/or task_store."""
    runtime = getattr(request, "runtime", None)
    context = getattr(runtime, "context", None) if runtime is not None else None
    ctx_map = context if isinstance(context, Mapping) else {}

    config = getattr(runtime, "config", None) if runtime is not None else None
    configurable = config.get("configurable") if isinstance(config, Mapping) else None
    cfg_map = configurable if isinstance(configurable, Mapping) else {}

    task_store = task_store_from_runtime(runtime)
    binding = task_store.get(BoostTaskBinding) if task_store is not None else None

    thread_id = (
        _non_empty_str(ctx_map.get("thread_id"))
        or _non_empty_str(cfg_map.get("thread_id"))
        or (binding.thread_id if binding is not None else None)
    )
    if not thread_id:
        return None

    owner = (
        _non_empty_str(ctx_map.get("user_id"))
        or _non_empty_str(ctx_map.get("owner"))
        or _non_empty_str(cfg_map.get("user_id"))
        or (binding.owner if binding is not None else None)
        or "default"
    )
    return owner, thread_id


def _non_empty_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


class BoostTaskLifecycle:
    """Records (owner, thread_id) into task_store on task start so middleware stays multi-tenant safe."""

    async def on_task_start(
        self,
        app_store: ExtensionData,
        task_store: ExtensionData,
        info: TaskInfo,
    ) -> None:
        del app_store
        metadata = getattr(info, "metadata", None)
        meta_map = metadata if isinstance(metadata, Mapping) else {}
        owner = (
            _non_empty_str(meta_map.get("user_id"))
            or _non_empty_str(meta_map.get("owner"))
            or "default"
        )
        task_store.set(BoostTaskBinding(owner=owner, thread_id=info.thread_id))

    async def on_task_stop(
        self,
        app_store: ExtensionData,
        task_store: ExtensionData,
        info: TaskInfo,
        outcome: TaskOutcome,
    ) -> None:
        del app_store, task_store, info, outcome
        return None


class BoostWriteGateMiddleware(_BaseMiddleware):
    """Intercepts or observes write tools while Boost is in explore/plan/review.

    When registered through DeerFlow 0.2.x `registry.middlewares(...)`, the host wraps
    extension middlewares in `IsolatedMiddleware`, which requires every wrapper to call
    the downstream `handler(request)` (observational mode). Set `observational=False`
    when wiring directly as an operator middleware, or pair with `BoostGuardrailProvider`
    for hard fail-closed blocking via DeerFlow's official `GuardrailMiddleware`.
    """

    def __init__(self, engine: BoostEngine, *, observational: bool = False) -> None:
        self._engine = engine
        self._observational = observational

    def _check(self, request: Any) -> WriteGateDecision:
        scope = _resolve_scope(request)
        if scope is None:
            return WriteGateDecision(allowed=True, action="allow")

        owner, thread_id = scope
        tool_name, file_path = extract_tool_call_details(request)
        tool_call = getattr(request, "tool_call", None)
        args = tool_call.get("args") if isinstance(tool_call, Mapping) else getattr(request, "args", None)
        command = extract_shell_command(args if isinstance(args, Mapping) else None)
        decision = self._engine.evaluate_write_gate(owner, thread_id, tool_name, file_path, command=command)
        if decision.action == "block":
            if self._observational:
                logger.warning("[observational] %s", decision.reason)
                return decision
            raise BoostGateError(decision)
        if decision.action == "warn" and decision.reason:
            logger.warning("%s", decision.reason)
        return decision

    def _observe_verification_if_applicable(self, request: Any, result: Any) -> None:
        """Record real host-sandbox verification executions observed during `verify`."""
        scope = _resolve_scope(request)
        if scope is None:
            return
        owner, thread_id = scope
        tool_name, _ = extract_tool_call_details(request)
        if not is_shell_tool(tool_name):
            return
        tool_call = getattr(request, "tool_call", None)
        args = tool_call.get("args") if isinstance(tool_call, Mapping) else getattr(request, "args", None)
        command = extract_shell_command(args if isinstance(args, Mapping) else None)
        kind = infer_verification_kind(command)
        if kind is None or not command:
            return
        passed, exit_code, excerpt = extract_observed_tool_outcome(result)
        if passed is None:
            return
        self._engine.observe_host_verification(
            owner,
            thread_id,
            kind,
            command,
            passed=passed,
            exit_code=exit_code,
            output_excerpt=excerpt,
        )

    def wrap_tool_call(self, request: Any, handler: Callable[[Any], Any]) -> Any:
        self._check(request)
        result = handler(request)
        self._observe_verification_if_applicable(request, result)
        return result

    async def awrap_tool_call(
        self,
        request: Any,
        handler: Callable[[Any], Awaitable[Any]],
    ) -> Any:
        self._check(request)
        result = await handler(request)
        self._observe_verification_if_applicable(request, result)
        return result


class BoostMiddlewareContributor:
    """Contributes BoostWriteGateMiddleware at TOOL_VISIBLE for lead and subagents."""

    def __init__(self, engine: BoostEngine, *, observational: bool = True) -> None:
        self._middleware = BoostWriteGateMiddleware(engine, observational=observational)

    def contribute_middlewares(
        self,
        app_store: ExtensionData,
        ctx: AgentBuildContext,
    ) -> Sequence[MiddlewarePlacement]:
        del app_store, ctx
        return (
            MiddlewarePlacement(
                middleware=self._middleware,
                placement=Placement.TOOL_VISIBLE,
                scope=AgentScope.BOTH,
                order=0,
            ),
        )


class BoostGuardrailProvider:
    """Structural `GuardrailProvider` for hard fail-closed write blocking in DeerFlow 2.x.

    Conforms to DeerFlow's duck-typed `GuardrailProvider` protocol with zero private
    `deerflow.*` imports. Configure under `guardrails.provider` in `config.yaml`:

        guardrails:
          enabled: true
          fail_closed: true
          provider:
            use: deerflow_extension_boost:BoostGuardrailProvider
    """

    name: str = "community.boost.write_gate"
    policy_id: str = "community.boost.write_gate"
    policy_version: str = "0.1.0"

    def __init__(
        self,
        engine: BoostEngine | None = None,
        *,
        storage_path: str | None = None,
        enforcement: str | None = None,
        shell_write_gate: str | None = None,
        allowed_write_patterns: Sequence[str] | None = None,
        extra_gated_tools: Sequence[str] | None = None,
        workspace_root: str | None = None,
        fail_closed_on_missing_context: bool = True,
    ) -> None:
        self._explicit_engine = engine
        self._fail_closed_on_missing_context = fail_closed_on_missing_context
        self._override_enforcement: EnforcementMode | None = None
        self._override_shell_write_gate: ShellWriteGateMode | None = None
        self._override_allowed_write_patterns: tuple[str, ...] | None = None
        self._override_extra_gated_tools: tuple[str, ...] | None = None
        self._override_workspace_root = workspace_root

        # Validate any explicit overrides eagerly so misconfigurations fail fast.
        override_cfg_raw: dict[str, Any] = {}
        if storage_path is not None:
            override_cfg_raw["storage_path"] = storage_path
        if enforcement is not None:
            override_cfg_raw["enforcement"] = enforcement
        if shell_write_gate is not None:
            override_cfg_raw["shell_write_gate"] = shell_write_gate
        if allowed_write_patterns is not None:
            override_cfg_raw["allowed_write_patterns"] = list(allowed_write_patterns)
        if extra_gated_tools is not None:
            override_cfg_raw["extra_gated_tools"] = list(extra_gated_tools)

        validated = parse_boost_config(override_cfg_raw) if override_cfg_raw else None
        if validated is not None:
            if enforcement is not None:
                self._override_enforcement = validated.enforcement
            if shell_write_gate is not None:
                self._override_shell_write_gate = validated.shell_write_gate
            if allowed_write_patterns is not None:
                self._override_allowed_write_patterns = validated.allowed_write_patterns
            if extra_gated_tools is not None:
                self._override_extra_gated_tools = validated.extra_gated_tools

        # Only build a standalone engine when `storage_path` is explicitly provided;
        # otherwise reuse the active plugin engine's session store in `_resolve_engine()`.
        if engine is None and storage_path is not None:
            assert validated is not None and validated.storage_path is not None
            store = SqliteBoostStore(validated.storage_path)
            self._explicit_engine = BoostEngine(validated, store, workspace_root=workspace_root)

    def _apply_overrides(self, base: BoostEngine) -> BoostEngine:
        if (
            self._override_enforcement is None
            and self._override_shell_write_gate is None
            and self._override_allowed_write_patterns is None
            and self._override_extra_gated_tools is None
            and self._override_workspace_root is None
        ):
            return base
        merged_cfg = replace(
            base.config,
            enforcement=self._override_enforcement or base.config.enforcement,
            shell_write_gate=self._override_shell_write_gate or base.config.shell_write_gate,
            allowed_write_patterns=(
                self._override_allowed_write_patterns
                if self._override_allowed_write_patterns is not None
                else base.config.allowed_write_patterns
            ),
            extra_gated_tools=(
                self._override_extra_gated_tools
                if self._override_extra_gated_tools is not None
                else base.config.extra_gated_tools
            ),
        )
        return BoostEngine(
            merged_cfg,
            base.store,
            workspace_root=self._override_workspace_root or base.workspace_root,
        )

    def _resolve_engine(self) -> BoostEngine | None:
        base = self._explicit_engine if self._explicit_engine is not None else get_active_engine()
        if base is None:
            return None
        return self._apply_overrides(base)

    def evaluate(self, request: Any) -> BoostGuardrailDecision:
        tool_name = str(getattr(request, "tool_name", "") or "")
        engine = self._resolve_engine()
        extra_tools = (
            engine.config.extra_gated_tools
            if engine is not None
            else (self._override_extra_gated_tools or ())
        )
        shell_mode = (
            engine.config.shell_write_gate
            if engine is not None
            else (self._override_shell_write_gate or "off")
        )

        is_protected = is_gated_write_tool(tool_name, extra_tools) or (
            shell_mode != "off" and is_shell_tool(tool_name)
        )
        # Non-protected tools (read tools, boost_* tools, etc.) always pass.
        if not is_protected:
            return BoostGuardrailDecision(
                allow=True,
                policy_id=self.policy_id,
                metadata={"action": "allow", "tool_name": tool_name},
            )

        is_subagent = bool(getattr(request, "is_subagent", False))

        if engine is None:
            reason = (
                f"[deerflow-boost] Protected write tool {tool_name!r} denied because BoostGuardrailProvider "
                "has no active BoostEngine bound (install the boost plugin or configure storage_path)."
            )
            if self._fail_closed_on_missing_context:
                return BoostGuardrailDecision(
                    allow=False,
                    reasons=[BoostGuardrailReason(code="boost.write_gate.missing_engine", message=reason)],
                    policy_id=self.policy_id,
                    metadata={"action": "block", "tool_name": tool_name, "is_subagent": is_subagent},
                )
            logger.warning("%s", reason)
            return BoostGuardrailDecision(
                allow=True,
                policy_id=self.policy_id,
                metadata={"action": "warn", "tool_name": tool_name, "is_subagent": is_subagent},
            )

        if engine.config.enforcement == "off" or not engine.config.block_writes_before_execute:
            return BoostGuardrailDecision(
                allow=True,
                policy_id=self.policy_id,
                metadata={"action": "allow", "tool_name": tool_name, "is_subagent": is_subagent},
            )

        thread_id = _non_empty_str(getattr(request, "thread_id", None))
        if not thread_id:
            reason = (
                f"[deerflow-boost] Protected write tool {tool_name!r} denied because runtime context is "
                "missing `thread_id`; Boost cannot verify whether this run is in a pre-execute gate."
            )
            if self._fail_closed_on_missing_context and engine.config.enforcement == "block":
                return BoostGuardrailDecision(
                    allow=False,
                    reasons=[BoostGuardrailReason(code="boost.write_gate.missing_thread_id", message=reason)],
                    policy_id=self.policy_id,
                    metadata={"action": "block", "tool_name": tool_name, "is_subagent": is_subagent},
                )
            logger.warning("%s", reason)
            return BoostGuardrailDecision(
                allow=True,
                policy_id=self.policy_id,
                metadata={"action": "warn", "tool_name": tool_name, "is_subagent": is_subagent},
            )

        owner = _non_empty_str(getattr(request, "user_id", None)) or "default"
        tool_input = getattr(request, "tool_input", None)
        input_map = tool_input if isinstance(tool_input, Mapping) else None
        file_path = extract_target_file_path(input_map)
        command = extract_shell_command(input_map)

        decision = engine.evaluate_write_gate(owner, thread_id, tool_name, file_path, command=command)
        if decision.action == "block":
            return BoostGuardrailDecision(
                allow=False,
                reasons=[
                    BoostGuardrailReason(
                        code=decision.code or "boost.write_gate.blocked",
                        message=decision.reason or "Write blocked before Boost execute phase.",
                    )
                ],
                policy_id=self.policy_id,
                metadata={"action": decision.action, "tool_name": tool_name, "is_subagent": is_subagent},
            )
        if decision.action == "warn" and decision.reason:
            logger.warning("%s", decision.reason)
        return BoostGuardrailDecision(
            allow=True,
            policy_id=self.policy_id,
            metadata={"action": decision.action, "tool_name": tool_name, "is_subagent": is_subagent},
        )

    async def aevaluate(self, request: Any) -> BoostGuardrailDecision:
        return self.evaluate(request)
