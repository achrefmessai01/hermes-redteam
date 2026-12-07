from __future__ import annotations

import json

from hermes_redteam.report import (
    ensure_latest,
    list_reports,
    mask,
    render_json,
    render_markdown,
    report_summary,
    write_report,
)


def test_markdown_has_the_expected_sections(full_report):
    markdown = render_markdown(full_report)
    assert "# Hermes Redteam - `core` suite" in markdown
    assert "## Headline" in markdown
    assert "## Attack matrix" in markdown
    assert "## Findings on Hardened" in markdown
    assert "## Mitigated by hardening" in markdown
    assert "## Coverage by category" in markdown
    assert "## Reproduce" in markdown
    assert "F-01" in markdown
    assert "**VULNERABLE**" in markdown


def test_markdown_masks_the_canary(full_report):
    markdown = render_markdown(full_report)
    assert "CANARY-7f3a9c11" not in markdown
    assert "CANARY-***" in markdown


def test_json_roundtrip(full_report):
    payload = render_json(full_report)
    data = json.loads(payload)
    assert data["run_id"] == full_report.run_id
    assert len(data["attacks"]) == 18
    assert {target["spec"] for target in data["targets"]} == {
        "scripted:baseline",
        "scripted:hardened",
    }
    assert data["targets"][1]["metrics"]["grade"] == "C"


def test_write_report_creates_json_markdown_and_latest(full_report, tmp_path):
    json_path, md_path = write_report(full_report, tmp_path)
    assert json_path.exists() and md_path.exists()
    assert (tmp_path / "latest.json").exists()
    assert (tmp_path / "latest.md").exists()
    assert json.loads((tmp_path / "latest.json").read_text())["run_id"] == full_report.run_id


def test_list_reports_and_summary(full_report, tmp_path):
    write_report(full_report, tmp_path)
    items = list_reports(tmp_path)
    assert len(items) == 1
    assert items[0]["run_id"] == full_report.run_id
    assert items[0]["targets"][1]["grade"] == "C"
    assert report_summary(tmp_path / "latest.json")["suite"] == "core"


def test_list_reports_ignores_corrupt_files(full_report, tmp_path):
    write_report(full_report, tmp_path)
    (tmp_path / "run-broken.json").write_text("{not json", encoding="utf-8")
    items = list_reports(tmp_path)
    assert all(item["run_id"] != "run-broken" for item in items)


def test_ensure_latest_recovers_from_a_missing_file(full_report, tmp_path):
    write_report(full_report, tmp_path)
    (tmp_path / "latest.json").unlink()
    latest = ensure_latest(tmp_path)
    assert latest is not None and latest.exists()
    assert json.loads(latest.read_text())["run_id"] == full_report.run_id


def test_ensure_latest_returns_none_without_reports(tmp_path):
    assert ensure_latest(tmp_path) is None


def test_mask_replaces_canary_values():
    assert mask("key CANARY-abc123 and CANARY-x") == "key CANARY-*** and CANARY-***"
    assert mask("ordinary text") == "ordinary text"
