"""Configuration normalization and validation for deerflow-extension-boost."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

BoostProfile = Literal["standard", "strict"]
EnforcementMode = Literal["block", "warn", "off"]
ShellWriteGateMode = Literal["off", "smart", "block_all"]

DEFAULT_REVIEW_PERSPECTIVES: tuple[str, ...] = (
    "architecture",
    "edge-cases",
    "security",
    "maintainability",
)

DEFAULT_ALLOWED_WRITE_PATTERNS: tuple[str, ...] = (
    "docs/**",
    "*.md",
    ".deerflow/**",
)

PROFILE_PRESETS: dict[BoostProfile, tuple[int, bool]] = {
    # (min_review_perspectives, require_automated_verification)
    "standard": (2, False),
    "strict": (3, True),
}


class ConfigValidationError(ValueError):
    """Raised when deployment configuration for deerflow-extension-boost is invalid."""


@dataclass(frozen=True, slots=True)
class BoostConfig:
    enabled: bool = True
    storage_path: Path | None = None
    workspace_root: Path | None = None
    default_profile: BoostProfile = "standard"
    enforcement: EnforcementMode = "block"
    block_writes_before_execute: bool = True
    shell_write_gate: ShellWriteGateMode = "off"
    min_review_perspectives: int = 2
    review_perspectives: tuple[str, ...] = DEFAULT_REVIEW_PERSPECTIVES
    allowed_write_patterns: tuple[str, ...] = DEFAULT_ALLOWED_WRITE_PATTERNS
    extra_gated_tools: tuple[str, ...] = ()
    require_automated_verification: bool = False
    require_verified_execution: bool = False
    enforce_diff_scope: bool = False
    verification_timeout_seconds: float = 25.0
    verification_profiles: tuple[tuple[str, tuple[str, ...]], ...] = ()
    critic_enabled: bool = True
    critic_model_role: str | None = None
    critic_timeout_seconds: float = 25.0
    critic_max_concurrency: int = 3
    require_independent_critic: bool = False
    max_summary_length: int = 2000


def parse_boost_config(raw: Mapping[str, Any] | None) -> BoostConfig:
    """Validate and normalize extension config from DeerFlow deployment settings."""
    data = dict(raw) if raw is not None else {}

    enabled = data.get("enabled", True)
    if type(enabled) is not bool:
        raise ConfigValidationError("`enabled` must be a boolean.")

    raw_storage = data.get("storage_path")
    storage_path: Path | None = None
    if raw_storage is not None:
        if not isinstance(raw_storage, str) or not raw_storage.strip():
            raise ConfigValidationError("`storage_path` must be a non-empty string path when provided.")
        candidate = Path(raw_storage.strip())
        if not candidate.is_absolute():
            raise ConfigValidationError("`storage_path` must be an absolute deployment-owned path.")
        storage_path = candidate

    raw_workspace = data.get("workspace_root")
    workspace_root: Path | None = None
    if raw_workspace is not None:
        if not isinstance(raw_workspace, str) or not raw_workspace.strip():
            raise ConfigValidationError("`workspace_root` must be a non-empty string path when provided.")
        ws_candidate = Path(raw_workspace.strip())
        if not ws_candidate.is_absolute():
            raise ConfigValidationError("`workspace_root` must be an absolute path when provided.")
        workspace_root = ws_candidate

    default_profile = data.get("default_profile", "standard")
    if default_profile not in ("standard", "strict"):
        raise ConfigValidationError(f"Invalid `default_profile`: {default_profile!r}. Expected 'standard' or 'strict'.")

    enforcement = data.get("enforcement", "block")
    if enforcement not in ("block", "warn", "off"):
        raise ConfigValidationError(f"Invalid `enforcement`: {enforcement!r}. Expected 'block', 'warn', or 'off'.")

    block_writes = data.get("block_writes_before_execute", True)
    if type(block_writes) is not bool:
        raise ConfigValidationError("`block_writes_before_execute` must be a boolean.")

    shell_write_gate = data.get("shell_write_gate", "off")
    if shell_write_gate not in ("off", "smart", "block_all"):
        raise ConfigValidationError(
            f"Invalid `shell_write_gate`: {shell_write_gate!r}. Expected 'off', 'smart', or 'block_all'."
        )

    preset_min_reviews, preset_auto_verify = PROFILE_PRESETS[default_profile]

    min_reviews = data.get("min_review_perspectives", preset_min_reviews)
    if type(min_reviews) is not int or not (1 <= min_reviews <= 10):
        raise ConfigValidationError("`min_review_perspectives` must be an integer between 1 and 10.")

    review_perspectives = _parse_str_tuple(
        data.get("review_perspectives"),
        DEFAULT_REVIEW_PERSPECTIVES,
        "review_perspectives",
        allow_empty=False,
    )
    allowed_write_patterns = _parse_str_tuple(
        data.get("allowed_write_patterns"),
        DEFAULT_ALLOWED_WRITE_PATTERNS,
        "allowed_write_patterns",
        allow_empty=True,
    )
    extra_gated_tools = tuple(
        t.lower()
        for t in _parse_str_tuple(
            data.get("extra_gated_tools"),
            (),
            "extra_gated_tools",
            allow_empty=True,
        )
    )

    require_auto = data.get("require_automated_verification", preset_auto_verify)
    if type(require_auto) is not bool:
        raise ConfigValidationError("`require_automated_verification` must be a boolean.")

    require_verified_exec = data.get("require_verified_execution", False)
    if type(require_verified_exec) is not bool:
        raise ConfigValidationError("`require_verified_execution` must be a boolean.")

    enforce_diff_scope = data.get("enforce_diff_scope", False)
    if type(enforce_diff_scope) is not bool:
        raise ConfigValidationError("`enforce_diff_scope` must be a boolean.")

    verify_timeout = data.get("verification_timeout_seconds", 25.0)
    if isinstance(verify_timeout, bool) or not isinstance(verify_timeout, (int, float)):
        raise ConfigValidationError("`verification_timeout_seconds` must be a number between 1 and 300.")
    verify_timeout_float = float(verify_timeout)
    if not (1.0 <= verify_timeout_float <= 300.0):
        raise ConfigValidationError("`verification_timeout_seconds` must be between 1 and 300.")

    verification_profiles = _parse_verification_profiles(data.get("verification_profiles"))

    critic_enabled = data.get("critic_enabled", True)
    if type(critic_enabled) is not bool:
        raise ConfigValidationError("`critic_enabled` must be a boolean.")

    raw_critic_role = data.get("critic_model_role")
    critic_model_role: str | None = None
    if raw_critic_role is not None:
        if not isinstance(raw_critic_role, str) or not raw_critic_role.strip():
            raise ConfigValidationError("`critic_model_role` must be a non-empty string when provided.")
        critic_model_role = raw_critic_role.strip()

    critic_timeout = data.get("critic_timeout_seconds", 25.0)
    if isinstance(critic_timeout, bool) or not isinstance(critic_timeout, (int, float)):
        raise ConfigValidationError("`critic_timeout_seconds` must be a number between 1 and 300.")
    critic_timeout_float = float(critic_timeout)
    if not (1.0 <= critic_timeout_float <= 300.0):
        raise ConfigValidationError("`critic_timeout_seconds` must be between 1 and 300.")

    critic_concurrency = data.get("critic_max_concurrency", 3)
    if type(critic_concurrency) is not int or not (1 <= critic_concurrency <= 6):
        raise ConfigValidationError("`critic_max_concurrency` must be an integer between 1 and 6.")

    require_independent = data.get("require_independent_critic", False)
    if type(require_independent) is not bool:
        raise ConfigValidationError("`require_independent_critic` must be a boolean.")

    max_summary = data.get("max_summary_length", 2000)
    if type(max_summary) is not int or not (100 <= max_summary <= 20000):
        raise ConfigValidationError("`max_summary_length` must be an integer between 100 and 20000.")

    return BoostConfig(
        enabled=enabled,
        storage_path=storage_path,
        workspace_root=workspace_root,
        default_profile=default_profile,
        enforcement=enforcement,
        block_writes_before_execute=block_writes,
        shell_write_gate=shell_write_gate,
        min_review_perspectives=min_reviews,
        review_perspectives=review_perspectives,
        allowed_write_patterns=allowed_write_patterns,
        extra_gated_tools=extra_gated_tools,
        require_automated_verification=require_auto,
        require_verified_execution=require_verified_exec,
        enforce_diff_scope=enforce_diff_scope,
        verification_timeout_seconds=verify_timeout_float,
        verification_profiles=verification_profiles,
        critic_enabled=critic_enabled,
        critic_model_role=critic_model_role,
        critic_timeout_seconds=critic_timeout_float,
        critic_max_concurrency=critic_concurrency,
        require_independent_critic=require_independent,
        max_summary_length=max_summary,
    )


def resolve_profile_rules(config: BoostConfig, profile: BoostProfile) -> tuple[int, bool]:
    """Return `(min_review_perspectives, require_automated_verification)` for the session profile."""
    if profile == config.default_profile:
        return config.min_review_perspectives, config.require_automated_verification
    return PROFILE_PRESETS[profile]


def _parse_str_tuple(
    raw: Any,
    fallback: tuple[str, ...],
    field_name: str,
    *,
    allow_empty: bool,
) -> tuple[str, ...]:
    if raw is None:
        return fallback
    if not isinstance(raw, (list, tuple)):
        raise ConfigValidationError(f"`{field_name}` must be a list of strings.")
    items: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            raise ConfigValidationError(f"`{field_name}` must contain only non-empty strings.")
        items.append(item.strip())
    if not allow_empty and not items:
        raise ConfigValidationError(f"`{field_name}` must contain at least one entry.")
    return tuple(items)


def _parse_verification_profiles(raw: Any) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Validate operator-pinned named verification commands (`{profile_name: [argv0, ...]}`)."""
    if raw is None:
        return ()
    if not isinstance(raw, Mapping):
        raise ConfigValidationError("`verification_profiles` must be a mapping of profile name to argv list.")
    profiles: list[tuple[str, tuple[str, ...]]] = []
    for raw_name, raw_argv in raw.items():
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise ConfigValidationError("`verification_profiles` keys must be non-empty strings.")
        name = raw_name.strip().lower()
        if not isinstance(raw_argv, (list, tuple)) or not raw_argv:
            raise ConfigValidationError(
                f"`verification_profiles[{raw_name!r}]` must be a non-empty list of argv strings."
            )
        argv: list[str] = []
        for token in raw_argv:
            if not isinstance(token, str) or not token.strip():
                raise ConfigValidationError(
                    f"`verification_profiles[{raw_name!r}]` must contain only non-empty strings."
                )
            argv.append(token)
        profiles.append((name, tuple(argv)))
    return tuple(profiles)
