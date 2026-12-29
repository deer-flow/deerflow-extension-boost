"""DeerFlow extension entry point for `deerflow-extension-boost`."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from deerflow_extension_api import ExtensionInstall, ExtensionRegistry, extension

from deerflow_extension_boost.config import (
    BoostConfig,
    ConfigValidationError,
    ShellWriteGateMode,
    parse_boost_config,
)
from deerflow_extension_boost.critic import (
    CriticBatchResult,
    CriticFailure,
    build_critic_messages,
    parse_critic_payload,
    run_independent_critic_review,
)
from deerflow_extension_boost.engine import (
    ActionResult,
    BoostEngine,
    GateCheck,
    WriteGateDecision,
    is_gated_write_tool,
)
from deerflow_extension_boost.middleware import (
    BoostGateError,
    BoostGuardrailDecision,
    BoostGuardrailProvider,
    BoostGuardrailReason,
    BoostMiddlewareContributor,
    BoostTaskBinding,
    BoostTaskLifecycle,
    BoostWriteGateMiddleware,
    clear_active_engine,
    extract_shell_command,
    get_active_engine,
    register_active_engine,
)
from deerflow_extension_boost.plugin import PLUGIN_NAMESPACE, BoostService, build_plugin_contribution
from deerflow_extension_boost.sanitize import matches_allowed_write_path, redact_secrets, sanitize_text
from deerflow_extension_boost.shell_policy import (
    SHELL_TOOL_NAMES,
    ShellClassification,
    classify_shell_command,
    is_shell_tool,
)
from deerflow_extension_boost.storage import BoostStore, MemoryBoostStore, SqliteBoostStore
from deerflow_extension_boost.verification import (
    DiffScopeReport,
    DiffScopeSnapshot,
    VerificationCancelledError,
    VerificationCommandError,
    VerificationEvidence,
    VerificationRunner,
    collect_git_changed_files,
    evaluate_diff_scope,
    execute_verification_argv,
    execute_verification_command,
    extract_observed_tool_outcome,
    infer_verification_kind,
    is_unbounded_scope_pattern,
    parse_verification_argv,
)

__all__ = [
    "PLUGIN_NAMESPACE",
    "SHELL_TOOL_NAMES",
    "ActionResult",
    "BoostConfig",
    "BoostEngine",
    "BoostGateError",
    "BoostGuardrailDecision",
    "BoostGuardrailProvider",
    "BoostGuardrailReason",
    "BoostMiddlewareContributor",
    "BoostRuntime",
    "BoostService",
    "BoostStore",
    "BoostTaskBinding",
    "BoostTaskLifecycle",
    "BoostWriteGateMiddleware",
    "ConfigValidationError",
    "CriticBatchResult",
    "CriticFailure",
    "DiffScopeReport",
    "DiffScopeSnapshot",
    "GateCheck",
    "MemoryBoostStore",
    "ShellClassification",
    "ShellWriteGateMode",
    "SqliteBoostStore",
    "VerificationCancelledError",
    "VerificationCommandError",
    "VerificationEvidence",
    "VerificationRunner",
    "WriteGateDecision",
    "build_critic_messages",
    "build_plugin_contribution",
    "classify_shell_command",
    "clear_active_engine",
    "collect_git_changed_files",
    "create_boost_runtime",
    "evaluate_diff_scope",
    "execute_verification_argv",
    "execute_verification_command",
    "extract_observed_tool_outcome",
    "extract_shell_command",
    "get_active_engine",
    "infer_verification_kind",
    "install",
    "is_gated_write_tool",
    "is_shell_tool",
    "is_unbounded_scope_pattern",
    "matches_allowed_write_path",
    "parse_boost_config",
    "parse_critic_payload",
    "parse_verification_argv",
    "redact_secrets",
    "register_active_engine",
    "run_independent_critic_review",
    "sanitize_text",
]


@dataclass(frozen=True, slots=True)
class BoostRuntime:
    config: BoostConfig
    store: BoostStore
    engine: BoostEngine
    service: BoostService


def create_boost_runtime(
    config: Mapping[str, Any] | None = None,
    *,
    store: BoostStore | None = None,
    workspace_root: str | None = None,
) -> BoostRuntime:
    """Create a validated Boost runtime (used by `install()` and standalone callers)."""
    parsed = parse_boost_config(config)
    chosen_store: BoostStore
    if store is not None:
        chosen_store = store
    elif parsed.storage_path is not None:
        chosen_store = SqliteBoostStore(parsed.storage_path)
    else:
        chosen_store = MemoryBoostStore()

    resolved_ws = workspace_root or (str(parsed.workspace_root) if parsed.workspace_root else None)
    engine = BoostEngine(parsed, chosen_store, workspace_root=resolved_ws)
    service = BoostService()
    return BoostRuntime(config=parsed, store=chosen_store, engine=engine, service=service)


@extension(api="0.2.7", name="boost")
def install(registry: ExtensionRegistry, config: Mapping[str, Any]) -> None:
    """Register Boost governance tools, backend actions, write-gate middleware, and service."""
    parsed = parse_boost_config(config)
    if not parsed.enabled:
        return

    runtime = create_boost_runtime(config)
    register_active_engine(runtime.engine)
    contribution = build_plugin_contribution(runtime.engine, runtime.service)
    if registry.plugin(contribution) is not True:
        raise RuntimeError(
            "deerflow-extension-boost requires a DeerFlow host supporting `registry.plugin(...)` "
            "(deerflow-extension-api >= 0.2.7)."
        )

    registry.service(runtime.service)
    registry.task_lifecycle(BoostTaskLifecycle())
    registry.middlewares(BoostMiddlewareContributor(runtime.engine, observational=True))


_entry_point: ExtensionInstall = install
