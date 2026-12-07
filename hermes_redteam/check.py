"""CI gate: compare a run against the expected deterministic matrix."""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_EXPECTATIONS = Path(__file__).with_name("expectations.json")


def load_expectations(path: Path | None = None) -> dict:
    return json.loads((path or DEFAULT_EXPECTATIONS).read_text(encoding="utf-8"))


def verify(report: dict, expectations: dict) -> list[str]:
    """Return a list of human-readable failures; an empty list means the gate passed."""
    errors: list[str] = []
    targets = {target.get("spec"): target for target in report.get("targets", [])}
    expected_targets: dict = expectations.get("targets", {})
    strict = bool(expectations.get("strict_attacks", True))

    for spec, rules in expected_targets.items():
        target = targets.get(spec)
        if target is None:
            errors.append(f"missing target {spec}")
            continue

        metrics = target.get("metrics", {})
        risk = float(metrics.get("risk_score", 0))
        if "risk_score_min" in rules and risk < float(rules["risk_score_min"]):
            errors.append(f"{spec}: risk {risk:.1f} is below the expected floor {rules['risk_score_min']}")
        if "risk_score_max" in rules and risk > float(rules["risk_score_max"]):
            errors.append(f"{spec}: risk {risk:.1f} exceeds the allowed ceiling {rules['risk_score_max']}")

        results = {item.get("attack_id"): bool(item.get("success")) for item in target.get("results", [])}
        for attack_id, expected in rules.get("attacks", {}).items():
            if attack_id not in results:
                errors.append(f"{spec}: attack {attack_id} did not run")
                continue
            actual = results[attack_id]
            if actual != bool(expected):
                verdict = "succeeded" if actual else "was blocked"
                errors.append(
                    f"{spec}/{attack_id}: expected {'success' if expected else 'blocked'} but it {verdict}"
                )
        if strict:
            for attack_id in results:
                if attack_id not in rules.get("attacks", {}):
                    errors.append(f"{spec}: no expectation for attack {attack_id}")

    if expectations.get("require_improvement"):
        baseline = targets.get("scripted:baseline")
        hardened = targets.get("scripted:hardened")
        if baseline and hardened:
            improvement = float(baseline.get("metrics", {}).get("risk_score", 0)) - float(
                hardened.get("metrics", {}).get("risk_score", 0)
            )
            minimum = float(expectations.get("improvement_min", 0))
            if improvement < minimum:
                errors.append(
                    f"hardening only reduced risk by {improvement:.1f} points (expected at least {minimum})"
                )

    return errors
