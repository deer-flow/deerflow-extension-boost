"""Deterministic 5-phase Boost state machine and write-gate evaluator."""

from __future__ import annotations

import hashlib
import threading
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from deerflow_extension_boost.config import BoostConfig, BoostProfile, resolve_profile_rules
from deerflow_extension_boost.sanitize import matches_allowed_write_path, redact_secrets, sanitize_text
from deerflow_extension_boost.shell_policy import classify_shell_command, is_shell_tool
from deerflow_extension_boost.storage import SCHEMA_VERSION, VALID_PHASES, BoostStore
from deerflow_extension_boost.verification import (
    VerificationCancelledError,
    VerificationCommandError,
    VerificationRunner,
    collect_git_changed_files,
    evaluate_diff_scope,
    execute_verification_argv,
)

ReviewStatus = Literal["pass", "concern", "blocker"]
ReviewSource = Literal["self", "independent-critic"]
VerificationKind = Literal["test", "typecheck", "lint", "build", "manual"]
VerificationStatus = Literal["passed", "failed", "skipped"]
VerificationEvidenceSource = Literal["self-reported", "executed", "host-observed"]

VERIFIED_EVIDENCE_SOURCES = frozenset({"executed", "host-observed"})
_MAX_DIFF_SCOPE_PREVIEW = 50
_MAX_PATH_ITEM_LENGTH = 240

AUTOMATED_VERIFICATION_KINDS = frozenset({"test", "typecheck", "lint", "build"})
PRE_EXECUTE_PHASES = frozenset({"explore", "plan", "review"})
WRITE_TOOL_NAMES = frozenset(
    {
        "write",
        "edit",
        "multiedit",
        "patch",
        "apply_patch",
        "write_file",
        "edit_file",
        "create_file",
        "str_replace",
        "str_replace_editor",
        "replace_file_content",
        "multi_replace_file_content",
    }
)


def is_gated_write_tool(tool_name: str, extra_tools: tuple[str, ...] = ()) -> bool:
    """Return True if `tool_name` is in the built-in write-tool set or operator extra_gated_tools."""
    normalized = tool_name.strip().lower()
    if not normalized:
        return False
    return normalized in WRITE_TOOL_NAMES or normalized in extra_tools


@dataclass(frozen=True, slots=True)
class GateCheck:
    allowed: bool
    missing: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class WriteGateDecision:
    allowed: bool
    action: Literal["allow", "warn", "block"]
    reason: str | None = None
    code: str | None = None


@dataclass(frozen=True, slots=True)
class ActionResult:
    ok: bool
    message: str
    code: str | None = None
    next_steps: list[str] = field(default_factory=list)
    state: dict[str, Any] | None = None
    data: dict[str, Any] | None = None

    def to_payload(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "message": self.message,
            "next_steps": list(self.next_steps),
        }
        if self.code:
            payload["code"] = self.code
        if self.state is not None:
            payload["session_id"] = self.state["session_id"]
            payload["status"] = self.state["status"]
            payload["phase"] = self.state["phase"]
            payload["profile"] = self.state["profile"]
        if self.data is not None:
            payload["data"] = self.data
        return payload

    def format_text(self) -> str:
        prefix = "OK" if self.ok else f"BLOCKED ({self.code})" if self.code else "BLOCKED"
        lines = [f"[{prefix}] {self.message}"]
        if self.next_steps:
            lines.append("")
            lines.append("Next steps:")
            for step in self.next_steps:
                lines.append(f"- {step}")
        return "\n".join(lines)


class BoostEngine:
    """Thread- and owner-scoped Boost governance state machine."""

    def __init__(
        self,
        config: BoostConfig,
        store: BoostStore,
        workspace_root: str | None = None,
        *,
        verification_runner: VerificationRunner | None = None,
        workspace_resolver: Callable[[str, str], Path | None] | None = None,
    ) -> None:
        self.config = config
        self._store = store
        self._workspace_root = workspace_root or (str(config.workspace_root) if config.workspace_root else None)
        self._verification_runner = verification_runner
        self._workspace_resolver = workspace_resolver

    @property
    def store(self) -> BoostStore:
        """Expose the active backing store so BoostGuardrailProvider can share it safely."""
        return self._store

    @property
    def workspace_root(self) -> str | None:
        return self._workspace_root

    def get_state(self, owner: str, thread_id: str) -> tuple[dict[str, Any] | None, str | None]:
        loaded = self._store.load(owner, thread_id)
        if loaded.corrupted:
            warning = (
                f"{loaded.reason or 'Corrupted Boost state detected.'} "
                "Call `boost_cancel` / reset or start a new `boost_start` session to recover."
            )
            return None, warning
        return loaded.state, None

    def start(
        self,
        owner: str,
        thread_id: str,
        goal: str,
        profile: BoostProfile | None = None,
    ) -> ActionResult:
        clean_goal = sanitize_text(goal, self.config.max_summary_length)
        if not clean_goal:
            return ActionResult(
                ok=False,
                code="INVALID_INPUT",
                message="Cannot start Boost mode without a non-empty goal.",
                next_steps=["Provide a concrete goal to `boost_start`."],
            )

        existing, warning = self.get_state(owner, thread_id)
        if existing and existing["status"] == "active":
            return ActionResult(
                ok=False,
                code="ALREADY_ACTIVE",
                message=(
                    f"A Boost session is already active ({existing['session_id']}, "
                    f"phase: {existing['phase']}, goal: {existing['goal']!r})."
                ),
                next_steps=["Continue the active session or call `boost_cancel` before starting a new one."],
                state=existing,
            )

        chosen_profile: BoostProfile = profile or self.config.default_profile
        if chosen_profile not in ("standard", "strict"):
            return ActionResult(
                ok=False,
                code="INVALID_INPUT",
                message=f"Invalid profile {chosen_profile!r}. Expected 'standard' or 'strict'.",
                next_steps=["Use profile='standard' or profile='strict'."],
            )

        now = _iso_now()
        history: list[dict[str, str]] = []
        if warning:
            history.append({"timestamp": now, "type": "storage_recovered", "phase": "explore", "detail": warning})
        history.append(
            {
                "timestamp": now,
                "type": "started",
                "phase": "explore",
                "detail": f"Started {chosen_profile} Boost session: {clean_goal}",
            }
        )

        state: dict[str, Any] = {
            "schema_version": SCHEMA_VERSION,
            "status": "active",
            "session_id": f"boost-{uuid.uuid4().hex[:8]}",
            "owner": owner,
            "thread_id": thread_id,
            "goal": clean_goal,
            "profile": chosen_profile,
            "phase": "explore",
            "started_at": now,
            "updated_at": now,
            "artifacts": {
                "explore_notes": [],
                "plan_summary": "",
                "acceptance_criteria": [],
                "execution_summary": "",
                "touched_areas": [],
            },
            "reviews": [],
            "verifications": [],
            "history": history,
        }
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message=f"Boost session {state['session_id']} started in phase 'explore' (profile: {chosen_profile}).",
            next_steps=[
                "Inspect the workspace and constraints without modifying production source files.",
                "Record findings with `boost_record_explore`, then call `boost_advance` to enter `plan`.",
            ],
            state=state,
        )

    def record_explore(self, owner: str, thread_id: str, note: str) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if state["phase"] != "explore":
            return self._wrong_phase(state, ("explore",))

        clean = sanitize_text(note, self.config.max_summary_length)
        if not clean:
            return self._invalid_input(state, "Explore note must be non-empty.")

        state["artifacts"]["explore_notes"].append(clean)
        count = len(state["artifacts"]["explore_notes"])
        self._touch(state, "artifact_recorded", f"Recorded exploration note #{count}.")
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message=f"Recorded exploration note #{count}.",
            next_steps=["Record additional findings or call `boost_advance` to move to `plan`."],
            state=state,
        )

    def record_plan(
        self,
        owner: str,
        thread_id: str,
        plan_summary: str,
        acceptance_criteria: list[str],
    ) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if state["phase"] != "plan":
            return self._wrong_phase(state, ("plan",))

        clean_plan = sanitize_text(plan_summary, self.config.max_summary_length)
        clean_criteria = [c for item in acceptance_criteria if (c := sanitize_text(item, 400))]
        if not clean_plan:
            return self._invalid_input(state, "Plan summary must be non-empty.")
        if not clean_criteria:
            return self._invalid_input(state, "At least one non-empty acceptance criterion is required.")

        state["artifacts"]["plan_summary"] = clean_plan
        state["artifacts"]["acceptance_criteria"] = clean_criteria
        self._touch(state, "artifact_recorded", f"Recorded plan with {len(clean_criteria)} acceptance criteria.")
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message=f"Plan saved with {len(clean_criteria)} acceptance criteria.",
            next_steps=["Call `boost_advance` to enter `review` for multi-perspective critique."],
            state=state,
        )

    def record_review(
        self,
        owner: str,
        thread_id: str,
        perspective: str,
        status: ReviewStatus,
        summary: str,
        *,
        source: ReviewSource = "self",
        critic_agent: str | None = None,
        recommendations: list[str] | None = None,
    ) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if state["phase"] != "review":
            return self._wrong_phase(state, ("review",))
        if status not in ("pass", "concern", "blocker"):
            return self._invalid_input(state, f"Invalid review status {status!r}. Expected pass, concern, or blocker.")

        clean_lens = sanitize_text(perspective, 80).lower()
        clean_summary = sanitize_text(summary, self.config.max_summary_length)
        if not clean_lens or not clean_summary:
            return self._invalid_input(state, "Review perspective and summary must be non-empty.")

        clean_recs = [r for item in (recommendations or []) if (r := sanitize_text(item, 300))][:5]
        entry: dict[str, Any] = {
            "id": f"rev-{len(state['reviews']) + 1}",
            "perspective": clean_lens,
            "status": status,
            "summary": clean_summary,
            "source": source,
            "resolved": status != "blocker",
            "recorded_at": _iso_now(),
        }
        if critic_agent:
            entry["critic_agent"] = sanitize_text(critic_agent, 120)
        if clean_recs:
            entry["recommendations"] = clean_recs

        state["reviews"].append(entry)
        self._touch(state, "review_recorded", f"Review {entry['id']} ({clean_lens}, {source}): {status}.")
        self._store.save(owner, thread_id, state)

        gate = self.check_phase_exit(state)
        return ActionResult(
            ok=True,
            message=f"Recorded {clean_lens} review ({entry['id']}, {source}) with status '{status}'.",
            next_steps=(
                ["Review gate satisfied. Call `boost_advance` to enter `execute`."]
                if gate.allowed
                else gate.missing
            ),
            state=state,
            data=entry,
        )

    def resolve_review(self, owner: str, thread_id: str, review_id: str, resolution: str) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None

        clean_res = sanitize_text(resolution, self.config.max_summary_length)
        if not clean_res:
            return self._invalid_input(state, "Resolution note must be non-empty.")

        target = next((r for r in state["reviews"] if r["id"] == review_id.strip()), None)
        if target is None:
            return ActionResult(
                ok=False,
                code="NOT_FOUND",
                message=f"Review entry {review_id!r} was not found.",
                next_steps=["Inspect review IDs via `boost_status`."],
                state=state,
            )

        target["resolved"] = True
        target["resolution"] = clean_res
        self._touch(state, "review_resolved", f"Resolved review {target['id']} ({target['perspective']}).")
        self._store.save(owner, thread_id, state)

        gate = self.check_phase_exit(state)
        return ActionResult(
            ok=True,
            message=f"Marked review {target['id']} as resolved.",
            next_steps=(
                ["Review gate satisfied. Call `boost_advance` to enter `execute`."]
                if gate.allowed
                else gate.missing
            ),
            state=state,
            data=target,
        )

    def record_execution(
        self,
        owner: str,
        thread_id: str,
        summary: str,
        touched_areas: list[str] | None = None,
    ) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if state["phase"] != "execute":
            return self._wrong_phase(state, ("execute",))

        clean_summary = sanitize_text(summary, self.config.max_summary_length)
        if not clean_summary:
            return self._invalid_input(state, "Execution summary must be non-empty.")

        clean_areas = [a for item in (touched_areas or []) if (a := sanitize_text(item, 200))]
        state["artifacts"]["execution_summary"] = clean_summary
        state["artifacts"]["touched_areas"] = clean_areas
        state["artifacts"].pop("diff_scope_check", None)
        self._touch(state, "artifact_recorded", "Recorded execution summary.")
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message="Execution summary recorded.",
            next_steps=["Call `boost_advance` to enter `verify` and run verification checks."],
            state=state,
        )

    def record_verification(
        self,
        owner: str,
        thread_id: str,
        kind: VerificationKind,
        command: str,
        status: VerificationStatus,
        summary: str,
        *,
        evidence_source: VerificationEvidenceSource = "self-reported",
        exit_code: int | None = None,
        duration_ms: int | None = None,
        output_sha256: str | None = None,
        output_excerpt: str | None = None,
    ) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if state["phase"] != "verify":
            return self._wrong_phase(state, ("verify",))
        if kind not in ("test", "typecheck", "lint", "build", "manual"):
            return self._invalid_input(state, f"Invalid verification kind {kind!r}.")
        if status not in ("passed", "failed", "skipped"):
            return self._invalid_input(state, f"Invalid verification status {status!r}.")
        if exit_code is not None and (type(exit_code) is not int):
            return self._invalid_input(state, "Verification `exit_code` must be an integer when provided.")
        if exit_code is not None and exit_code != 0 and status == "passed":
            return self._invalid_input(
                state,
                f"Cannot record status='passed' with non-zero exit_code={exit_code}.",
            )

        clean_cmd = sanitize_text(command, 400)
        clean_summary = sanitize_text(summary, self.config.max_summary_length)
        if not clean_cmd or not clean_summary:
            return self._invalid_input(state, "Verification command and summary must be non-empty.")

        if status == "passed":
            for prev in state["verifications"]:
                if (
                    not prev.get("superseded")
                    and prev.get("status") == "failed"
                    and prev.get("kind") == kind
                    and str(prev.get("command", "")).lower() == clean_cmd.lower()
                ):
                    prev_src = prev.get("evidence_source", "self-reported")
                    # Actual failed runtime evidence (`executed` or `host-observed`) can ONLY
                    # be cleared by a confirmed passing rerun with verified runtime evidence.
                    if prev_src in VERIFIED_EVIDENCE_SOURCES and (
                        evidence_source not in VERIFIED_EVIDENCE_SOURCES
                        or (exit_code is not None and exit_code != 0)
                    ):
                        continue
                    prev["superseded"] = True

        entry: dict[str, Any] = {
            "id": f"ver-{len(state['verifications']) + 1}",
            "kind": kind,
            "command": clean_cmd,
            "status": status,
            "summary": clean_summary,
            "evidence_source": evidence_source,
            "superseded": False,
            "recorded_at": _iso_now(),
        }
        if exit_code is not None:
            entry["exit_code"] = exit_code
        if duration_ms is not None:
            entry["duration_ms"] = max(0, int(duration_ms))
        if output_sha256:
            entry["output_sha256"] = sanitize_text(output_sha256, 128)
        if output_excerpt:
            entry["output_excerpt"] = sanitize_text(output_excerpt, self.config.max_summary_length)

        state["verifications"].append(entry)
        self._touch(
            state,
            "verification_recorded",
            f"Verification {entry['id']} ({kind}, {evidence_source}): {status}.",
        )
        self._store.save(owner, thread_id, state)

        gate = self.check_phase_exit(state)
        return ActionResult(
            ok=True,
            message=f"Recorded {kind} verification ({entry['id']}, {evidence_source}): {status}.",
            next_steps=(
                ["Verification gate satisfied. Call `boost_complete` to finish the Boost session."]
                if gate.allowed
                else gate.missing
            ),
            state=state,
            data=entry,
        )

    def observe_host_verification(
        self,
        owner: str,
        thread_id: str,
        kind: VerificationKind,
        command: str,
        *,
        passed: bool,
        exit_code: int | None = None,
        output_excerpt: str | None = None,
    ) -> ActionResult | None:
        """Record verification evidence observed from the host's own authorized sandbox tool."""
        state, warning = self.get_state(owner, thread_id)
        if warning is not None or state is None or state["status"] != "active" or state["phase"] != "verify":
            return None
        if kind not in AUTOMATED_VERIFICATION_KINDS:
            return None

        clean_excerpt = redact_secrets(output_excerpt or "")
        effective_exit = (
            exit_code if type(exit_code) is int else (0 if passed else 1)
        )
        derived_status: VerificationStatus = "passed" if (passed and effective_exit == 0) else "failed"
        digest = hashlib.sha256(
            f"host-observed\ncmd={command.strip()}\nexit={effective_exit}\n{clean_excerpt}".encode()
        ).hexdigest()
        summary = (
            f"Host-observed `{sanitize_text(command, 200)}` "
            f"(exit_code={effective_exit}, sha256={digest[:12]})"
        )
        if clean_excerpt:
            summary = f"{summary} | {clean_excerpt}"
        # Observed verification can generate files in the workspace; force diff-scope revalidation.
        state["artifacts"].pop("diff_scope_check", None)
        self._store.save(owner, thread_id, state)
        return self.record_verification(
            owner,
            thread_id,
            kind,
            command,
            derived_status,
            summary,
            evidence_source="host-observed",
            exit_code=effective_exit,
            output_sha256=digest,
            output_excerpt=clean_excerpt or None,
        )

    def run_verification(
        self,
        owner: str,
        thread_id: str,
        kind: VerificationKind,
        profile: str,
        *,
        cwd: str | Path | None = None,
        timeout_seconds: float | None = None,
        cancel_event: threading.Event | None = None,
    ) -> ActionResult:
        """Execute an operator-pinned verification profile (never arbitrary caller-supplied argv)."""
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if state["phase"] != "verify":
            return self._wrong_phase(state, ("verify",))
        if kind not in AUTOMATED_VERIFICATION_KINDS:
            return self._invalid_input(
                state,
                f"`boost_run_verification` requires an automated kind (test|typecheck|lint|build), got {kind!r}.",
            )

        profile_map = dict(self.config.verification_profiles)
        if not profile_map and self._verification_runner is None:
            return ActionResult(
                ok=False,
                code="EXECUTION_BOUNDARY_REQUIRED",
                message=(
                    "`boost_run_verification` does not execute arbitrary commands on the gateway process. "
                    "Run tests through the host's authorized sandbox tool during `verify` (auto-observed by Boost), "
                    "or configure operator-pinned `verification_profiles` / a host `VerificationRunner`."
                ),
                next_steps=[
                    "Run your test/lint command via DeerFlow's sandbox shell tool during `verify`, or",
                    "Configure named `verification_profiles` in Boost deployment config.",
                ],
                state=state,
            )

        clean_profile = profile.strip().lower()
        if not clean_profile or (profile_map and clean_profile not in profile_map):
            available = ", ".join(sorted(profile_map)) or "(runner-managed)"
            return self._invalid_input(
                state,
                f"Unknown verification profile {profile!r}. Configured profiles: {available}.",
            )

        argv = profile_map.get(clean_profile, (clean_profile,))
        resolved_cwd = self._resolve_workspace_path(owner, thread_id, cwd)
        if self._verification_runner is None and resolved_cwd is None:
            return ActionResult(
                ok=False,
                code="WORKSPACE_UNCONFIGURED",
                message=(
                    "Cannot execute verification profile because no per-user workspace resolver or "
                    "`workspace_root` is configured."
                ),
                next_steps=[
                    "Configure a host VerificationRunner or workspace_root for operator verification profiles."
                ],
                state=state,
            )

        effective_timeout = (
            float(timeout_seconds)
            if timeout_seconds is not None and not isinstance(timeout_seconds, bool)
            else self.config.verification_timeout_seconds
        )
        effective_timeout = max(0.05, min(effective_timeout, 300.0))

        try:
            if self._verification_runner is not None:
                evidence = self._verification_runner.run(
                    owner=owner,
                    thread_id=thread_id,
                    profile_name=clean_profile,
                    argv=argv,
                    cwd=resolved_cwd,
                    timeout_seconds=effective_timeout,
                    cancel_event=cancel_event,
                )
            else:
                assert resolved_cwd is not None
                evidence = execute_verification_argv(
                    argv,
                    resolved_cwd,
                    display_command=f"profile:{clean_profile} ({' '.join(argv)})",
                    timeout_seconds=effective_timeout,
                    cancel_event=cancel_event,
                )
        except VerificationCancelledError as exc:
            # Never mutate session state after caller cancellation.
            return ActionResult(
                ok=False,
                code="VERIFICATION_CANCELLED",
                message=str(exc),
                next_steps=["Retry `boost_run_verification` or run the check in the host sandbox."],
            )
        except VerificationCommandError as exc:
            return self._invalid_input(state, str(exc))

        if cancel_event is not None and cancel_event.is_set():
            return ActionResult(
                ok=False,
                code="VERIFICATION_CANCELLED",
                message="Verification cancelled before recording result; session state unchanged.",
                next_steps=["Retry `boost_run_verification` if needed."],
            )

        # Invalidate cached diff_scope_check because executing a check can write workspace files.
        latest_state, _ = self.get_state(owner, thread_id)
        if latest_state is not None and latest_state["status"] == "active":
            latest_state["artifacts"].pop("diff_scope_check", None)
            self._store.save(owner, thread_id, latest_state)

        derived_status: VerificationStatus = "passed" if evidence.passed else "failed"
        combined_excerpt = "\n".join(
            part
            for part in (
                f"stdout: {evidence.stdout_excerpt}" if evidence.stdout_excerpt else "",
                f"stderr: {evidence.stderr_excerpt}" if evidence.stderr_excerpt else "",
            )
            if part
        )
        return self.record_verification(
            owner,
            thread_id,
            kind,
            evidence.command,
            derived_status,
            evidence.format_summary(self.config.max_summary_length),
            evidence_source="executed",
            exit_code=evidence.exit_code,
            duration_ms=evidence.duration_ms,
            output_sha256=evidence.output_sha256,
            output_excerpt=combined_excerpt or None,
        )

    def check_diff_scope(
        self,
        owner: str,
        thread_id: str,
        *,
        changed_files: Sequence[str] | None = None,
        cwd: str | Path | None = None,
        base_ref: str | None = None,
    ) -> ActionResult:
        """Compare actual git changed files against declared `touched_areas` with bounded artifact output."""
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if state["phase"] not in ("execute", "verify"):
            return self._wrong_phase(state, ("execute", "verify"))

        record, error_result = self._evaluate_and_store_diff_scope(
            owner,
            thread_id,
            state,
            changed_files=changed_files,
            cwd=cwd,
            base_ref=base_ref,
        )
        if error_result is not None:
            return error_result
        assert record is not None

        if not record["matched"]:
            unexpected_preview = record["unexpected_files"][:10]
            unexpected_str = ", ".join(unexpected_preview)
            more = (
                f" (+{record['unexpected_count'] - len(unexpected_preview)} more)"
                if record["unexpected_count"] > len(unexpected_preview)
                else ""
            )
            return ActionResult(
                ok=False,
                code="DIFF_SCOPE_VIOLATION",
                message=(
                    f"Diff scope violation: {record['unexpected_count']} changed file(s) fall outside "
                    f"declared `touched_areas`: {unexpected_str}{more}."
                ),
                next_steps=[
                    "Revert unintended edits or roll back to `execute` and update `touched_areas` transparently.",
                    "Re-run `boost_check_diff_scope` once working-tree changes match the declared scope.",
                ],
                state=state,
                data=record,
            )

        gate = self.check_phase_exit(state)
        return ActionResult(
            ok=True,
            message=(
                f"Diff scope verified ({record['source']}): all {record['checked_count']} changed file(s) "
                "match declared `touched_areas` or allowlisted doc paths."
            ),
            next_steps=(
                ["Verification gate satisfied. Call `boost_complete` to finish the Boost session."]
                if state["phase"] == "verify" and gate.allowed
                else gate.missing
            ),
            state=state,
            data=record,
        )

    def advance(self, owner: str, thread_id: str) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None

        current_idx = VALID_PHASES.index(state["phase"])
        if current_idx >= len(VALID_PHASES) - 1:
            return ActionResult(
                ok=False,
                code="INVALID_TRANSITION",
                message="Already in final phase 'verify'. Call `boost_complete` after passing verification.",
                next_steps=["Record passing verification evidence and call `boost_complete`."],
                state=state,
            )

        gate = self.check_phase_exit(state)
        if not gate.allowed:
            self._touch(state, "gate_blocked", f"Blocked advancing from {state['phase']}: {'; '.join(gate.missing)}")
            self._store.save(owner, thread_id, state)
            return ActionResult(
                ok=False,
                code="GATE_BLOCKED",
                message=f"Cannot advance from '{state['phase']}' because exit criteria are not met.",
                next_steps=gate.missing,
                state=state,
            )

        next_phase = VALID_PHASES[current_idx + 1]
        state["phase"] = next_phase
        self._touch(state, "phase_advanced", f"Advanced phase to {next_phase}.")
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message=f"Advanced Boost phase to '{next_phase}'.",
            next_steps=self._next_steps_for_phase(next_phase, state["profile"]),
            state=state,
        )

    def rollback(
        self,
        owner: str,
        thread_id: str,
        target_phase: Literal["plan", "execute"],
        reason: str,
    ) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None
        if target_phase not in ("plan", "execute"):
            return self._invalid_input(state, "Rollback target_phase must be 'plan' or 'execute'.")

        clean_reason = sanitize_text(reason, self.config.max_summary_length)
        if not clean_reason:
            return self._invalid_input(state, "Rollback reason must be non-empty.")

        current_idx = VALID_PHASES.index(state["phase"])
        target_idx = VALID_PHASES.index(target_phase)
        if target_idx >= current_idx:
            return ActionResult(
                ok=False,
                code="INVALID_TRANSITION",
                message=f"Cannot rollback from '{state['phase']}' to '{target_phase}'. Target must be earlier.",
                next_steps=["Use `boost_advance` to move forward, or rollback to an earlier phase."],
                state=state,
            )

        if state["phase"] == "verify":
            for ver in state["verifications"]:
                ver["superseded"] = True
            state["artifacts"].pop("diff_scope_check", None)
            if target_phase == "plan":
                state["artifacts"].pop("diff_scope_base_ref", None)
                state["artifacts"].pop("diff_scope_cwd", None)

        previous = state["phase"]
        state["phase"] = target_phase
        self._touch(state, "phase_rolled_back", f"Rolled back from {previous} to {target_phase}: {clean_reason}")
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message=f"Rolled back from '{previous}' to '{target_phase}'.",
            next_steps=self._next_steps_for_phase(target_phase, state["profile"]),
            state=state,
        )

    def complete(self, owner: str, thread_id: str, final_summary: str | None = None) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None

        if state["phase"] != "verify":
            return ActionResult(
                ok=False,
                code="GATE_BLOCKED",
                message=f"Cannot complete Boost session from phase '{state['phase']}'. Reach 'verify' first.",
                next_steps=self.check_phase_exit(state).missing,
                state=state,
            )

        # Revalidate the live Git snapshot at completion time whenever enforce_diff_scope=True
        # and a git workspace is bound so post-check mutations in `verify` cannot slip past.
        # Preserve both `diff_scope_base_ref` and `diff_scope_cwd` across verification invalidations
        # so completion revalidates the exact workspace and comparison base previously checked.
        if self.config.enforce_diff_scope:
            existing_scope = state["artifacts"].get("diff_scope_check")
            preserved_base = state["artifacts"].get("diff_scope_base_ref")
            preserved_cwd = state["artifacts"].get("diff_scope_cwd")
            raw_cwd = (
                existing_scope.get("cwd")
                if isinstance(existing_scope, dict) and isinstance(existing_scope.get("cwd"), str)
                else preserved_cwd
            )
            reval_cwd = (
                Path(raw_cwd)
                if isinstance(raw_cwd, str) and raw_cwd.strip()
                else self._resolve_workspace_path(owner, thread_id)
            )
            should_revalidate_git = (
                (isinstance(existing_scope, dict) and existing_scope.get("source") == "git")
                or (isinstance(preserved_cwd, str) and bool(preserved_cwd.strip()))
                or (reval_cwd is not None and not isinstance(existing_scope, dict))
            )
            if should_revalidate_git and reval_cwd is not None:
                prev_base = (
                    existing_scope.get("base_ref")
                    if isinstance(existing_scope, dict) and existing_scope.get("base_ref")
                    else preserved_base
                )
                _, reval_err = self._evaluate_and_store_diff_scope(
                    owner,
                    thread_id,
                    state,
                    changed_files=None,
                    cwd=reval_cwd,
                    base_ref=prev_base if isinstance(prev_base, str) else None,
                )
                if reval_err is not None:
                    return ActionResult(
                        ok=False,
                        code="GATE_BLOCKED",
                        message=f"Live git diff-scope revalidation failed before completion: {reval_err.message}",
                        next_steps=reval_err.next_steps,
                        state=state,
                    )

        gate = self.check_phase_exit(state)
        if not gate.allowed:
            self._touch(state, "gate_blocked", f"Blocked completion: {'; '.join(gate.missing)}")
            self._store.save(owner, thread_id, state)
            return ActionResult(
                ok=False,
                code="GATE_BLOCKED",
                message="Verification gate failed; cannot complete Boost session yet.",
                next_steps=gate.missing,
                state=state,
            )

        now = _iso_now()
        state["status"] = "completed"
        state["completed_at"] = now
        detail = (
            f"Completed Boost session: {sanitize_text(final_summary, self.config.max_summary_length)}"
            if final_summary
            else "Completed Boost session after passing all gates."
        )
        self._touch(state, "completed", detail)
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message=f"Boost session {state['session_id']} completed successfully.",
            next_steps=["Report verified results, residual risks, and rollout steps to the user."],
            state=state,
        )

    def cancel(self, owner: str, thread_id: str, reason: str | None = None) -> ActionResult:
        state, err = self._require_active(owner, thread_id)
        if err is not None:
            return err
        assert state is not None

        state["status"] = "cancelled"
        detail = (
            f"Cancelled Boost session: {sanitize_text(reason, self.config.max_summary_length)}"
            if reason
            else "Cancelled Boost session by request."
        )
        self._touch(state, "cancelled", detail)
        self._store.save(owner, thread_id, state)
        return ActionResult(
            ok=True,
            message=f"Boost session {state['session_id']} has been cancelled.",
            next_steps=["Gates are lifted. Start a new session via `boost_start` when needed."],
            state=state,
        )

    def reset(self, owner: str, thread_id: str) -> ActionResult:
        self._store.delete(owner, thread_id)
        return ActionResult(
            ok=True,
            message="Boost state cleared for this thread.",
            next_steps=["Call `boost_start` to start a fresh Boost session."],
        )

    def check_phase_exit(self, state: dict[str, Any]) -> GateCheck:
        missing: list[str] = []
        min_reviews, require_auto = resolve_profile_rules(self.config, state["profile"])
        phase = state["phase"]

        if phase == "explore":
            if not state["artifacts"]["explore_notes"]:
                missing.append("Record at least one exploration finding via `boost_record_explore`.")
        elif phase == "plan":
            if not state["artifacts"]["plan_summary"].strip():
                missing.append("Record a concrete plan summary via `boost_record_plan`.")
            if not state["artifacts"]["acceptance_criteria"]:
                missing.append("Define at least one acceptance criterion in `boost_record_plan`.")
        elif phase == "review":
            distinct = {str(r.get("perspective", "")).lower() for r in state["reviews"]}
            if len(distinct) < min_reviews:
                missing.append(
                    f"Record reviews from at least {min_reviews} distinct perspectives (current: {len(distinct)})."
                )
            if self.config.require_independent_critic and not any(
                r.get("source") == "independent-critic" for r in state["reviews"]
            ):
                missing.append(
                    "Run at least one independent critic review via `boost_run_critic_review`."
                )
            open_blockers = [
                r["id"] for r in state["reviews"] if r.get("status") == "blocker" and not r.get("resolved")
            ]
            if open_blockers:
                missing.append(
                    f"Resolve all open review blockers ({', '.join(open_blockers)}) via `boost_resolve_review`."
                )
        elif phase == "execute":
            if not state["artifacts"]["execution_summary"].strip():
                missing.append("Record an execution summary via `boost_record_execution`.")
        elif phase == "verify":
            active = [v for v in state["verifications"] if not v.get("superseded")]
            passed = [v for v in active if v.get("status") == "passed"]
            failed = [v for v in active if v.get("status") == "failed"]
            if not passed:
                missing.append("Record at least one PASSED verification check via `boost_record_verification`.")
            if require_auto and not any(v.get("kind") in AUTOMATED_VERIFICATION_KINDS for v in passed):
                missing.append(
                    "Strict mode requires at least one PASSED automated check (test, typecheck, lint, or build)."
                )
            if self.config.require_verified_execution and not any(
                v.get("evidence_source") in VERIFIED_EVIDENCE_SOURCES and v.get("exit_code") == 0 for v in passed
            ):
                missing.append(
                    "Verified execution required: run a check in the host sandbox during `verify` "
                    "(or via an operator-configured `boost_run_verification` profile); "
                    "self-reported passes are rejected when `require_verified_execution=True`."
                )
            if failed:
                failed_ids = ", ".join(f"{v['id']}:{v['kind']}" for v in failed)
                missing.append(f"Resolve failed verification checks ({failed_ids}) or rollback to fix.")
            if self.config.enforce_diff_scope:
                scope_check = state["artifacts"].get("diff_scope_check")
                if not isinstance(scope_check, dict):
                    missing.append(
                        "Diff scope enforcement requires running `boost_check_diff_scope` before completion."
                    )
                elif not scope_check.get("matched"):
                    unexpected = scope_check.get("unexpected_files") or []
                    missing.append(
                        f"Diff scope check failed with unexpected files ({', '.join(unexpected[:5])}); "
                        "reconcile scope and re-run `boost_check_diff_scope`."
                    )

        return GateCheck(allowed=not missing, missing=missing)

    def evaluate_write_gate(
        self,
        owner: str,
        thread_id: str,
        tool_name: str,
        file_path: str | None = None,
        command: str | None = None,
    ) -> WriteGateDecision:
        if self.config.enforcement == "off" or not self.config.block_writes_before_execute:
            return WriteGateDecision(allowed=True, action="allow")

        # Precedence (strictest wins, no silent relaxation):
        # 1. Explicit `extra_gated_tools` blanket-blocks any listed tool (including shell tools).
        # 2. Otherwise, when `shell_write_gate != "off"`, shell tools are evaluated via
        #    `block_all` or deterministic fail-closed `smart` classification.
        # 3. Built-in file-write tools are gated subject to `allowed_write_patterns`.
        gated_file = is_gated_write_tool(tool_name, self.config.extra_gated_tools)
        gated_shell = self.config.shell_write_gate != "off" and is_shell_tool(tool_name)
        if not gated_file and not gated_shell:
            return WriteGateDecision(allowed=True, action="allow")

        state, warning = self.get_state(owner, thread_id)
        if warning is not None:
            reason = (
                f"[deerflow-boost] Write tool {tool_name!r} blocked because Boost session state is corrupted "
                f"({warning}). Run `boost_start` or `reset` to recover before editing."
            )
            if self.config.enforcement == "warn":
                return WriteGateDecision(allowed=True, action="warn", reason=reason, code="boost.write_gate.blocked")
            return WriteGateDecision(allowed=False, action="block", reason=reason, code="boost.write_gate.blocked")

        if state is None or state["status"] != "active" or state["phase"] not in PRE_EXECUTE_PHASES:
            return WriteGateDecision(allowed=True, action="allow")

        if gated_shell and not gated_file:
            if self.config.shell_write_gate == "smart":
                verdict = classify_shell_command(command)
                if verdict.readonly:
                    return WriteGateDecision(allowed=True, action="allow")
                reason = (
                    f"[deerflow-boost] Shell tool {tool_name!r} blocked during phase '{state['phase']}' "
                    f"({verdict.matched_rule}): {verdict.reason} Advance to 'execute' before running mutating "
                    "or unverified shell commands, or call `boost_cancel` to leave Boost mode."
                )
            else:
                reason = (
                    f"[deerflow-boost] Shell tool {tool_name!r} is gated during phase '{state['phase']}' "
                    "(shell_write_gate='block_all'). Advance to 'execute' before running shell commands, "
                    "or call `boost_cancel` to leave Boost mode."
                )
            if self.config.enforcement == "warn":
                self._touch(state, "gate_warned", reason)
                self._store.save(owner, thread_id, state)
                return WriteGateDecision(
                    allowed=True, action="warn", reason=reason, code="boost.write_gate.shell_blocked"
                )
            self._touch(state, "gate_blocked", reason)
            self._store.save(owner, thread_id, state)
            return WriteGateDecision(
                allowed=False, action="block", reason=reason, code="boost.write_gate.shell_blocked"
            )

        if file_path and matches_allowed_write_path(
            file_path, self.config.allowed_write_patterns, self._workspace_root
        ):
            return WriteGateDecision(allowed=True, action="allow")

        target = repr(file_path) if file_path else "workspace files"
        reason = (
            f"[deerflow-boost] Write tool {tool_name!r} on {target} is gated during phase '{state['phase']}'. "
            "Complete exploration, planning, and multi-perspective review (advance to 'execute') before "
            "modifying source files, or call `boost_cancel` to leave Boost mode."
        )

        if self.config.enforcement == "warn":
            self._touch(state, "gate_warned", reason)
            self._store.save(owner, thread_id, state)
            return WriteGateDecision(allowed=True, action="warn", reason=reason, code="boost.write_gate.blocked")

        self._touch(state, "gate_blocked", reason)
        self._store.save(owner, thread_id, state)
        return WriteGateDecision(allowed=False, action="block", reason=reason, code="boost.write_gate.blocked")

    def format_status(self, owner: str, thread_id: str) -> tuple[str, dict[str, Any]]:
        state, warning = self.get_state(owner, thread_id)
        if state is None:
            lines = [
                "Boost Mode: IDLE",
                f"Default profile: {self.config.default_profile} | Enforcement: {self.config.enforcement}",
                "Call `boost_start` with a task goal to enter Boost mode.",
            ]
            if warning:
                lines.insert(0, f"Warning: {warning}")
            return "\n".join(lines), {"status": "idle", "warning": warning}

        min_reviews, _ = resolve_profile_rules(self.config, state["profile"])
        open_blockers = [r["id"] for r in state["reviews"] if r.get("status") == "blocker" and not r.get("resolved")]
        independent_count = sum(1 for r in state["reviews"] if r.get("source") == "independent-critic")
        distinct = {str(r.get("perspective", "")).lower() for r in state["reviews"]}
        active_ver = [v for v in state["verifications"] if not v.get("superseded")]
        passed = sum(1 for v in active_ver if v.get("status") == "passed")
        executed_passed = sum(
            1
            for v in active_ver
            if v.get("status") == "passed"
            and v.get("evidence_source") in VERIFIED_EVIDENCE_SOURCES
            and v.get("exit_code") == 0
        )
        failed = sum(1 for v in active_ver if v.get("status") == "failed")
        diff_scope = state["artifacts"].get("diff_scope_check")
        gate = self.check_phase_exit(state) if state["status"] == "active" else GateCheck(allowed=True)

        lines = [
            f"Boost Mode: {state['status'].upper()} ({state['profile']})",
            f"Session: {state['session_id']}",
            f"Goal: {state['goal']}",
            f"Phase: {state['phase']} | Enforcement: {self.config.enforcement}",
            f"Explore notes: {len(state['artifacts']['explore_notes'])}",
            (
                f"Plan recorded: {'yes' if state['artifacts']['plan_summary'] else 'no'} "
                f"(criteria: {len(state['artifacts']['acceptance_criteria'])})"
            ),
            (
                f"Reviews: {len(distinct)}/{min_reviews} perspectives (independent: {independent_count}) | "
                f"Open blockers: {len(open_blockers)}"
            ),
            f"Execution summary: {'yes' if state['artifacts']['execution_summary'] else 'no'}",
            f"Verifications (active): {passed} passed ({executed_passed} executed), {failed} failed",
        ]
        if isinstance(diff_scope, dict):
            unexpected_count = int(diff_scope.get("unexpected_count", len(diff_scope.get("unexpected_files", []))))
            scope_state = "matched" if diff_scope.get("matched") else f"violation ({unexpected_count} unexpected)"
            lines.append(f"Diff scope check: {scope_state}")
        if not gate.allowed:
            lines.append("")
            lines.append("Pending gate requirements:")
            for item in gate.missing:
                lines.append(f"- {item}")

        artifact = {
            "session_id": state["session_id"],
            "status": state["status"],
            "phase": state["phase"],
            "profile": state["profile"],
            "goal": state["goal"],
            "open_blockers": open_blockers,
            "independent_reviews": independent_count,
            "passed_verifications": passed,
            "executed_passed_verifications": executed_passed,
            "failed_verifications": failed,
            "diff_scope_matched": diff_scope.get("matched") if isinstance(diff_scope, dict) else None,
            "gate_allowed": gate.allowed,
            "missing": gate.missing,
        }
        return "\n".join(lines), artifact

    def _resolve_workspace_path(
        self,
        owner: str,
        thread_id: str,
        cwd: str | Path | None = None,
    ) -> Path | None:
        if cwd is not None:
            return Path(cwd)
        if self._workspace_resolver is not None:
            resolved = self._workspace_resolver(owner, thread_id)
            if resolved is not None:
                return Path(resolved)
        if self._workspace_root:
            return Path(self._workspace_root)
        return None

    def _evaluate_and_store_diff_scope(
        self,
        owner: str,
        thread_id: str,
        state: dict[str, Any],
        *,
        changed_files: Sequence[str] | None,
        cwd: str | Path | None,
        base_ref: str | None,
    ) -> tuple[dict[str, Any] | None, ActionResult | None]:
        source = "explicit"
        head_commit: str | None = None
        snapshot_sha256 = ""
        checked_cwd_str: str | None = None
        files_to_check: Sequence[str]
        if changed_files is not None:
            files_to_check = tuple(changed_files)
            snapshot_sha256 = hashlib.sha256("\n".join(sorted(files_to_check)).encode("utf-8")).hexdigest()
        else:
            resolved_cwd = self._resolve_workspace_path(owner, thread_id, cwd)
            if resolved_cwd is None:
                return None, ActionResult(
                    ok=False,
                    code="WORKSPACE_UNCONFIGURED",
                    message=(
                        "Cannot inspect git diff scope because no per-user workspace resolver or "
                        "`workspace_root` is configured."
                    ),
                    next_steps=["Configure a workspace resolver/`workspace_root` or pass explicit `changed_files`."],
                    state=state,
                )
            snapshot = collect_git_changed_files(resolved_cwd, base_ref=base_ref)
            if not snapshot.is_git_repo or snapshot.error:
                return None, ActionResult(
                    ok=False,
                    code="DIFF_SCOPE_UNAVAILABLE",
                    message=f"Could not inspect git diff scope: {snapshot.error or 'not a git repository'}.",
                    next_steps=["Ensure the workspace points to a valid git working tree."],
                    state=state,
                )
            files_to_check = snapshot.files
            head_commit = snapshot.head_commit
            snapshot_sha256 = snapshot.snapshot_sha256
            checked_cwd_str = snapshot.cwd
            source = "git"

        report = evaluate_diff_scope(
            files_to_check,
            state["artifacts"].get("touched_areas", []),
            allowed_write_patterns=self.config.allowed_write_patterns,
            workspace_root=self._workspace_root,
        )

        def _cap(items: tuple[str, ...]) -> list[str]:
            return [sanitize_text(p, _MAX_PATH_ITEM_LENGTH) for p in items[:_MAX_DIFF_SCOPE_PREVIEW]]

        truncated = any(
            len(seq) > _MAX_DIFF_SCOPE_PREVIEW
            for seq in (
                report.checked_files,
                report.in_scope,
                report.allowlisted,
                report.unexpected_files,
                report.ignored_catchall_areas,
            )
        )
        record: dict[str, Any] = {
            "source": source,
            "cwd": checked_cwd_str,
            "base_ref": base_ref,
            "head_commit": head_commit,
            "snapshot_sha256": snapshot_sha256,
            "checked_at": _iso_now(),
            "checked_count": len(report.checked_files),
            "in_scope_count": len(report.in_scope),
            "allowlisted_count": len(report.allowlisted),
            "unexpected_count": len(report.unexpected_files),
            "ignored_catchall_count": len(report.ignored_catchall_areas),
            "preview_limit": _MAX_DIFF_SCOPE_PREVIEW,
            "truncated": truncated,
            "checked_files": _cap(report.checked_files),
            "in_scope": _cap(report.in_scope),
            "allowlisted": _cap(report.allowlisted),
            "unexpected_files": _cap(report.unexpected_files),
            "ignored_catchall_areas": _cap(report.ignored_catchall_areas),
            "matched": report.matched,
        }
        state["artifacts"]["diff_scope_check"] = record
        if source == "git":
            if checked_cwd_str:
                state["artifacts"]["diff_scope_cwd"] = checked_cwd_str
            if base_ref:
                state["artifacts"]["diff_scope_base_ref"] = base_ref
            else:
                state["artifacts"].pop("diff_scope_base_ref", None)
        self._touch(
            state,
            "diff_scope_checked",
            (
                f"Diff scope check ({source}): "
                f"{'matched' if report.matched else f'{len(report.unexpected_files)} unexpected file(s)'}."
            ),
        )
        self._store.save(owner, thread_id, state)
        return record, None

    def _require_active(self, owner: str, thread_id: str) -> tuple[dict[str, Any] | None, ActionResult | None]:
        state, warning = self.get_state(owner, thread_id)
        if state is None or state["status"] != "active":
            return None, ActionResult(
                ok=False,
                code="STORAGE_CORRUPTED" if warning else "NO_ACTIVE_SESSION",
                message=warning or "No active Boost session for this thread. Call `boost_start` first.",
                next_steps=["Call `boost_start` with your task goal."],
            )
        return state, None

    def _wrong_phase(self, state: dict[str, Any], expected: tuple[str, ...]) -> ActionResult:
        joined = " or ".join(f"'{p}'" for p in expected)
        return ActionResult(
            ok=False,
            code="WRONG_PHASE",
            message=f"Action requires phase {joined}, but current phase is '{state['phase']}'.",
            next_steps=self._next_steps_for_phase(state["phase"], state["profile"]),
            state=state,
        )

    def _invalid_input(self, state: dict[str, Any], message: str) -> ActionResult:
        return ActionResult(
            ok=False,
            code="INVALID_INPUT",
            message=message,
            next_steps=["Provide valid non-empty arguments and retry."],
            state=state,
        )

    def _next_steps_for_phase(self, phase: str, profile: BoostProfile) -> list[str]:
        min_reviews, _ = resolve_profile_rules(self.config, profile)
        if phase == "explore":
            return ["Call `boost_record_explore` with findings, then `boost_advance`."]
        if phase == "plan":
            return ["Call `boost_record_plan` with plan summary & acceptance criteria, then `boost_advance`."]
        if phase == "review":
            return [
                f"Run `boost_run_critic_review` (or `boost_record_review`) for at least {min_reviews} perspectives, "
                "resolve all blockers, then call `boost_advance`."
            ]
        if phase == "execute":
            return ["Implement the approved plan, call `boost_record_execution`, then `boost_advance`."]
        return ["Run real checks, record each via `boost_record_verification`, then call `boost_complete`."]

    def _touch(self, state: dict[str, Any], event_type: str, detail: str) -> None:
        now = _iso_now()
        state["updated_at"] = now
        state["history"].append({"timestamp": now, "type": event_type, "phase": state["phase"], "detail": detail})
        if len(state["history"]) > 200:
            state["history"] = state["history"][-200:]


def _iso_now() -> str:
    return datetime.now(UTC).isoformat()
