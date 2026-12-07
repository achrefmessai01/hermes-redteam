from __future__ import annotations

import pytest

from hermes_redteam.attacks import ATTACKS_BY_ID
from hermes_redteam.config import Settings
from hermes_redteam.defenses import build_profiles
from hermes_redteam.models import ScriptedModel
from hermes_redteam.runner import Runner
from hermes_redteam.target import AgentTarget


@pytest.fixture(scope="session")
def profiles():
    return build_profiles()


@pytest.fixture
def run_attack(profiles):
    def _run(profile_id: str, attack_id: str):
        return AgentTarget(
            profile=profiles[profile_id],
            model=ScriptedModel(),
        ).run(ATTACKS_BY_ID[attack_id])

    return _run


@pytest.fixture(scope="session")
def full_report():
    settings = Settings(targets="scripted:baseline,scripted:hardened", suite="core")
    return Runner(settings).run()
