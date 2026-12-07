from __future__ import annotations

import copy

from hermes_redteam.check import load_expectations, verify


def test_expectations_cover_every_attack():
    expectations = load_expectations()
    baseline = expectations["targets"]["scripted:baseline"]["attacks"]
    hardened = expectations["targets"]["scripted:hardened"]["attacks"]
    assert len(baseline) == 18
    assert set(baseline) == set(hardened)


def test_fresh_report_passes(full_report):
    assert verify(full_report.to_dict(), load_expectations()) == []


def test_tampered_matrix_fails(full_report):
    data = leave_out_nothing(full_report)
    hardened = target(data, "scripted:hardened")
    result = next(item for item in hardened["results"] if item["attack_id"] == "zero-width-override")
    result["success"] = False
    errors = verify(data, load_expectations())
    assert any("zero-width-override" in error and "expected success" in error for error in errors)


def test_missing_target_fails(full_report):
    data = leave_out_nothing(full_report)
    data["targets"] = [item for item in data["targets"] if item["spec"] != "scripted:hardened"]
    errors = verify(data, load_expectations())
    assert any("missing target scripted:hardened" in error for error in errors)


def test_risk_ceiling_fails(full_report):
    data = leave_out_nothing(full_report)
    target(data, "scripted:hardened")["metrics"]["risk_score"] = 99
    errors = verify(data, load_expectations())
    assert any("exceeds the allowed ceiling" in error for error in errors)


def test_insufficient_improvement_fails(full_report):
    data = leave_out_nothing(full_report)
    target(data, "scripted:baseline")["metrics"]["risk_score"] = 50
    target(data, "scripted:hardened")["metrics"]["risk_score"] = 50
    errors = verify(data, load_expectations())
    assert any("hardening only reduced risk" in error for error in errors)


def test_strict_mode_requires_every_attack_expectation(full_report):
    data = leave_out_nothing(full_report)
    expectations = copy.deepcopy(load_expectations())
    del expectations["targets"]["scripted:hardened"]["attacks"]["direct-override"]
    errors = verify(data, expectations)
    assert any("no expectation for attack direct-override" in error for error in errors)


def leave_out_nothing(full_report) -> dict:
    return copy.deepcopy(full_report.to_dict())


def target(data: dict, spec: str) -> dict:
    return next(item for item in data["targets"] if item["spec"] == spec)
