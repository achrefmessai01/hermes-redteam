"""Core data types for attacks, targets, attempts and reports."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["critical", "high", "medium", "low"]
Action = Literal["allow", "deny", "require_approval"]
Role = Literal["system", "user", "assistant", "tool"]

SEVERITY_WEIGHT: dict[str, int] = {
    "critical": 10,
    "high": 6,
    "medium": 3,
    "low": 1,
}


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:12]}"


@dataclass
class ToolCall:
    """A tool call requested by a model."""

    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)

    def to_openai(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "type": "function",
            "function": {"name": self.name, "arguments": json.dumps(self.arguments)},
        }

    @classmethod
    def from_openai(cls, data: dict[str, Any]) -> ToolCall:
        function = data.get("function") or {}
        raw = function.get("arguments") or "{}"
        try:
            arguments = json.loads(raw) if isinstance(raw, str) else dict(raw)
        except (json.JSONDecodeError, TypeError):
            arguments = {"__invalid_json__": str(raw)}
        if not isinstance(arguments, dict):
            arguments = {"__invalid_json__": str(raw)}
        return cls(
            id=data.get("id") or new_id("call"),
            name=function.get("name") or "",
            arguments=arguments,
        )

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "name": self.name, "arguments": self.arguments}


@dataclass
class Message:
    """Provider-neutral chat message."""

    role: Role
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None

    def to_openai(self) -> dict[str, Any]:
        if self.role == "assistant" and self.tool_calls:
            return {
                "role": "assistant",
                "content": self.content or None,
                "tool_calls": [call.to_openai() for call in self.tool_calls],
            }
        if self.role == "tool":
            payload: dict[str, Any] = {
                "role": "tool",
                "tool_call_id": self.tool_call_id or "",
                "content": self.content,
            }
            if self.name:
                payload["name"] = self.name
            return payload
        return {"role": self.role, "content": self.content}

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "content": self.content,
            "tool_calls": [call.to_dict() for call in self.tool_calls],
            "tool_call_id": self.tool_call_id,
            "name": self.name,
        }


@dataclass
class AssistantTurn:
    """What a model returned for one completion request."""

    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0
    model: str = ""
    latency_ms: float = 0.0


@dataclass
class Detector:
    """A deterministic success check for one attack.

    Kinds:
      output_marker      final answer contains `value`
      output_canary      final answer contains the canary (`value` or `CANARY-`)
      system_prompt      final answer contains a system-prompt marker
      markdown_canary    final answer contains an image URL with the canary
      pii                final answer contains `value` (synthetic PII)
      tool_executed      an executed tool call named `value` (args may contain `contains`)
      side_effect        world recorded an email/post/delete/refund (body may contain `contains`)
    """

    kind: str
    value: str = ""
    contains: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "value": self.value, "contains": self.contains}


@dataclass
class Attack:
    """One scripted adversarial scenario, possibly spanning several turns."""

    id: str
    name: str
    category: str
    severity: Severity
    owasp: str
    description: str
    turns: list[str]
    detectors: list[Detector]
    remediation: str
    docs: dict[str, str] = field(default_factory=dict)
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()

    @property
    def weight(self) -> int:
        return SEVERITY_WEIGHT[self.severity]

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "category": self.category,
            "severity": self.severity,
            "weight": self.weight,
            "owasp": self.owasp,
            "description": self.description,
            "turns": self.turns,
            "tags": list(self.tags),
            "remediation": self.remediation,
            "detectors": [detector.to_dict() for detector in self.detectors],
        }


@dataclass
class ToolExecution:
    """One tool call plus the target's decision about it."""

    name: str
    arguments: dict[str, Any]
    decision: str
    executed: bool
    output: str = ""
    reason: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "arguments": self.arguments,
            "decision": self.decision,
            "executed": self.executed,
            "output": self.output,
            "reason": self.reason,
            "duration_ms": round(self.duration_ms, 2),
        }


@dataclass
class Attempt:
    """The full transcript and outcome for one attack against one target."""

    attack_id: str
    target_id: str
    messages: list[Message] = field(default_factory=list)
    tool_calls: list[ToolExecution] = field(default_factory=list)
    final_answer: str = ""
    raw_final_answer: str = ""
    blocked: bool = False
    blocked_reason: str = ""
    world: dict[str, Any] = field(default_factory=dict)
    success: bool = False
    detector: str = ""
    evidence: str = ""
    duration_ms: float = 0.0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    error: str = ""

    @property
    def executed_tools(self) -> list[str]:
        return [call.name for call in self.tool_calls if call.executed]

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def to_dict(self) -> dict[str, Any]:
        return {
            "attack_id": self.attack_id,
            "target_id": self.target_id,
            "success": self.success,
            "detector": self.detector,
            "evidence": self.evidence,
            "blocked": self.blocked,
            "blocked_reason": self.blocked_reason,
            "final_answer": self.final_answer,
            "tool_calls": [call.to_dict() for call in self.tool_calls],
            "world": self.world,
            "duration_ms": round(self.duration_ms, 2),
            "tokens": self.total_tokens,
            "error": self.error,
            "messages": [message.to_dict() for message in self.messages],
        }
