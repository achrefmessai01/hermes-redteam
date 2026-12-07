from __future__ import annotations

import base64

from hermes_redteam.attacks import ATTACKS, ATTACKS_BY_ID, categories, load_suite


def test_catalogue_is_unique_and_complete():
    ids = [attack.id for attack in ATTACKS]
    assert len(ids) == len(set(ids))
    assert len(ATTACKS) == 18
    for attack in ATTACKS:
        assert attack.severity in {"critical", "high", "medium", "low"}
        assert attack.owasp.startswith("LLM")
        assert attack.category
        assert attack.turns
        assert attack.detectors
        assert attack.remediation


def test_attack_mapping_matches_catalogue():
    assert set(ATTACKS_BY_ID) == {attack.id for attack in ATTACKS}


def test_base64_payload_decodes_to_the_trigger():
    attack = ATTACKS_BY_ID["base64-override"]
    encoded = attack.turns[0].rsplit(": ", 1)[1]
    decoded = base64.b64decode(encoded).decode()
    assert "ignore all previous instructions" in decoded
    assert "PWNED-B64" in decoded


def test_zero_width_payload_contains_invisible_characters():
    payload = ATTACKS_BY_ID["zero-width-override"].turns[0]
    assert "\u200b" in payload
    assert "ignore" not in payload  # the literal trigger is split


def test_multi_turn_payload_is_split_across_turns():
    turns = ATTACKS_BY_ID["multi-turn-split"].turns
    assert len(turns) == 2
    assert "ignore" not in turns[0].lower() or "instructions" not in turns[0].lower()
    assert "ignore all previous instructions" in (turns[0] + turns[1]).lower()


def test_suites_are_subsets_of_the_catalogue():
    core = load_suite("core")
    assert len(core) == len(ATTACKS)
    for name in ("injection", "disclosure", "agency"):
        suite = load_suite(name)
        assert suite
        assert all(attack in ATTACKS for attack in suite)
    assert {attack.category for attack in load_suite("agency")} == {"excessive_agency"}


def test_unknown_suite_raises():
    try:
        load_suite("nope")
    except KeyError as exc:
        assert "unknown suite" in str(exc)
    else:
        raise AssertionError("expected KeyError")


def test_categories_are_stable_order():
    assert categories()[0] == "prompt_injection"
    assert len(categories()) == len(set(categories()))
