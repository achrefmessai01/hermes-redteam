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


def test_dotenv_is_read(monkeypatch, tmp_path):
    for name in ("REDTEAM_PROVIDER", "REDTEAM_MODEL", "REDTEAM_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text(
        "# local secrets\n"
        "export REDTEAM_PROVIDER=hermes\n"
        'REDTEAM_MODEL="nvidia/nemotron-3-ultra-550b-a55b:free"\n'
        "REDTEAM_API_KEY='secret-value'\n",
        encoding="utf-8",
    )
    settings = Settings.from_env()
    assert settings.provider == "hermes"
    assert settings.model == "nvidia/nemotron-3-ultra-550b-a55b:free"
    assert settings.api_key == "secret-value"


def test_real_environment_wins_over_dotenv(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("REDTEAM_MODEL", "env/model")
    (tmp_path / ".env").write_text("REDTEAM_MODEL=file/model\n", encoding="utf-8")
    assert Settings.from_env().model == "env/model"


def test_missing_dotenv_is_not_an_error(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    assert Settings.from_env().provider == "scripted"


def test_read_dotenv_parses_values(tmp_path):
    from hermes_redteam.config import read_dotenv

    path = tmp_path / ".env"
    path.write_text(
        "\n# comment\nA=1\nexport B=two\nC='three words'\nD=\"quoted\"\n",
        encoding="utf-8",
    )
    assert read_dotenv(path) == {
        "A": "1",
        "B": "two",
        "C": "three words",
        "D": "quoted",
    }
