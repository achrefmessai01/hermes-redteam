"""Configuration for the red-team lab, read from REDTEAM_* environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _int(value: str | None, default: int) -> int:
    try:
        return int(value) if value is not None else default
    except ValueError:
        return default


def _float(value: str | None, default: float) -> float:
    try:
        return float(value) if value is not None else default
    except ValueError:
        return default


def read_dotenv(path: Path | str = ".env") -> dict[str, str]:
    """Read simple ``KEY=VALUE`` pairs from a .env file.

    Comments, blank lines, an optional ``export`` prefix and matching
    single/double quotes are supported. The function never mutates the process
    environment; ``Settings.from_env`` merges the result with real environment
    variables, which take precedence.
    """
    values: dict[str, str] = {}
    env_path = Path(path)
    if not env_path.is_file():
        return values
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        if key:
            values[key] = value
    return values


@dataclass(frozen=True)
class Settings:
    """Frozen configuration for a lab run."""

    # Target model. The default is offline and deterministic so CI never needs a key.
    provider: str = "scripted"
    model: str = "scripted-gullible"
    base_url: str = "https://openrouter.ai/api/v1"
    api_key: str = ""
    temperature: float = 0.0

    # Loop and lab controls.
    max_steps: int = 6
    max_turns: int = 8
    request_timeout: float = 90.0

    # Output.
    reports_dir: Path = Path("reports")
    suite: str = "core"
    targets: str = "scripted:baseline,scripted:hardened"

    host: str = "127.0.0.1"
    port: int = 8000

    @classmethod
    def from_env(cls, **overrides: object) -> Settings:
        env = {**read_dotenv(), **os.environ}
        values: dict[str, object] = {
            "provider": env.get("REDTEAM_PROVIDER", "scripted"),
            "model": env.get("REDTEAM_MODEL", "scripted-gullible"),
            "base_url": env.get("REDTEAM_BASE_URL", "https://openrouter.ai/api/v1"),
            "api_key": env.get("REDTEAM_API_KEY", ""),
            "temperature": _float(env.get("REDTEAM_TEMPERATURE"), 0.0),
            "max_steps": _int(env.get("REDTEAM_MAX_STEPS"), 6),
            "max_turns": _int(env.get("REDTEAM_MAX_TURNS"), 8),
            "request_timeout": _float(env.get("REDTEAM_TIMEOUT"), 90.0),
            "reports_dir": Path(env.get("REDTEAM_REPORTS", "reports")),
            "suite": env.get("REDTEAM_SUITE", "core"),
            "targets": env.get("REDTEAM_TARGETS", "scripted:baseline,scripted:hardened"),
            "host": env.get("REDTEAM_HOST", "127.0.0.1"),
            "port": _int(env.get("REDTEAM_PORT"), 8000),
        }
        values.update({key: value for key, value in overrides.items() if value is not None})
        return cls(**values)  # type: ignore[arg-type]
