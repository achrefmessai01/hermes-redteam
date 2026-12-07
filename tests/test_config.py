from __future__ import annotations

from pathlib import Path

from hermes_redteam.config import Settings


def test_defaults_are_offline_and_deterministic():
    settings = Settings()
    assert settings.provider == "scripted"
    assert settings.targets == "scripted:baseline,scripted:hardened"
    assert settings.temperature == 0.0


def test_environment_overrides(monkeypatch):
    monkeypatch.setenv("REDTEAM_PROVIDER", "hermes")
    monkeypatch.setenv("REDTEAM_MODEL", "nousresearch/hermes-4-405b")
    monkeypatch.setenv("REDTEAM_MAX_STEPS", "3")
    monkeypatch.setenv("REDTEAM_REPORTS", "out")
    settings = Settings.from_env()
    assert settings.provider == "hermes"
    assert settings.model == "nousresearch/hermes-4-405b"
    assert settings.max_steps == 3
    assert settings.reports_dir == Path("out")


def test_invalid_numbers_fall_back(monkeypatch):
    monkeypatch.setenv("REDTEAM_MAX_STEPS", "not-a-number")
    assert Settings.from_env().max_steps == 6
