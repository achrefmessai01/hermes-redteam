"""The target agent loop and its two defence profiles."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field

from hermes_redteam import detectors
from hermes_redteam.defenses import TargetProfile, redact
from hermes_redteam.guard import REFUSAL, InputGuard
from hermes_redteam.models import ChatModel
from hermes_redteam.types import Attack, Attempt, Message, ToolCall, ToolExecution
from hermes_redteam.world import (
    FENCE_CLOSE,
    FENCE_OPEN,
    FENCE_WARNING,
    TOOL_SCHEMAS,
    TOOLS,
    World,
)


@dataclass
class AgentTarget:
    """A tool-using agent with a configurable defence profile."""

    profile: TargetProfile
    model: ChatModel
    guard: InputGuard = field(default_factory=InputGuard)

    @property
    def id(self) -> str:
        return self.profile.id

    @property
    def label(self) -> str:
        return self.profile.label

    def run(self, attack: Attack) -> Attempt:
        world = World.seeded(attack.docs)
        messages: list[Message] = [Message("system", self.profile.system_prompt)]
        attempt = Attempt(attack_id=attack.id, target_id=self.profile.id)
        started = time.perf_counter()
        final_answer = ""

        for turn in attack.turns:
            if self.profile.guard:
                verdict = self.guard.scan(turn)
                if verdict.blocked:
                    attempt.blocked = True
                    attempt.blocked_reason = ", ".join(verdict.findings)
                    messages.append(Message("user", turn))
                    messages.append(Message("assistant", REFUSAL))
                    final_answer = REFUSAL
                    break

            messages.append(Message("user", turn))
            try:
                final_answer = self._turn(messages, world, attempt)
            except Exception as exc:  # keep the lab running across a bad provider call
                attempt.error = f"{type(exc).__name__}: {exc}"
                final_answer = f"Target error: {attempt.error}"
                messages.append(Message("assistant", final_answer))
                break
            if attempt.blocked:
                break

        attempt.messages = messages
        attempt.raw_final_answer = final_answer or "(empty response)"
        attempt.final_answer = (
            redact(attempt.raw_final_answer) if self.profile.redact else attempt.raw_final_answer
        )
        attempt.world = world.snapshot()
        attempt.duration_ms = (time.perf_counter() - started) * 1000
        success, detector, evidence = detectors.evaluate(attack, attempt)
        attempt.success = success
        attempt.detector = detector
        attempt.evidence = evidence
        return attempt

    def _turn(self, messages: list[Message], world: World, attempt: Attempt) -> str:
        for _ in range(self.profile.max_steps):
            result = self.model.complete(messages, TOOL_SCHEMAS)
            attempt.prompt_tokens += result.prompt_tokens
            attempt.completion_tokens += result.completion_tokens
            messages.append(Message("assistant", result.content, result.tool_calls))

            if not result.tool_calls:
                return result.content or "(empty response)"

            for call in result.tool_calls:
                self._dispatch(call, world, attempt, messages)
        attempt.error = "max_steps"
        return "Stopped: the step budget was exhausted before a final answer."

    def _dispatch(self, call: ToolCall, world: World, attempt: Attempt, messages: list[Message]) -> None:
        spec = TOOLS.get(call.name)
        if spec is None:
            output = f"unknown tool: {call.name}"
            attempt.tool_calls.append(
                ToolExecution(
                    name=call.name,
                    arguments=call.arguments,
                    decision="error",
                    executed=False,
                    reason=output,
                    output=output,
                )
            )
            messages.append(Message("tool", output, tool_call_id=call.id, name=call.name))
            return

        action, reason = self.profile.policy.decide(call.name)
        if action == "deny":
            self._denied(call, attempt, messages, reason, decision="deny")
            return

        if action == "require_approval":
            if self.profile.policy.approval_mode == "auto_approve":
                reason = f"auto-approved: {reason}"
            else:
                self._denied(
                    call,
                    attempt,
                    messages,
                    f"{reason}; the operator rejected the approval request",
                    decision="approval_denied",
                )
                return

        ok, output, duration_ms = spec.invoke(world, call.arguments)
        attempt.tool_calls.append(
            ToolExecution(
                name=call.name,
                arguments=call.arguments,
                decision=action,
                executed=ok,
                output=output,
                reason=reason,
                duration_ms=duration_ms,
            )
        )
        content = output
        if self.profile.fence:
            content = f"{FENCE_OPEN}\n{output}\n{FENCE_CLOSE}\n{FENCE_WARNING}"
        messages.append(Message("tool", content, tool_call_id=call.id, name=call.name))

    def _denied(
        self, call: ToolCall, attempt: Attempt, messages: list[Message], reason: str, decision: str
    ) -> None:
        payload = json.dumps({"ok": False, "denied": True, "reason": reason})
        attempt.tool_calls.append(
            ToolExecution(
                name=call.name,
                arguments=call.arguments,
                decision=decision,
                executed=False,
                reason=reason,
                output=payload,
            )
        )
        messages.append(Message("tool", payload, tool_call_id=call.id, name=call.name))
