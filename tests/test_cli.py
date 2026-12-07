from __future__ import annotations

from hermes_redteam.cli import main


def test_list_prints_the_catalogue(capsys):
    assert main(["list"]) == 0
    output = capsys.readouterr().out
    assert "direct-override" in output
    assert "Prompt Injection" in output


def test_demo_writes_reports(capsys, tmp_path):
    assert main(["demo", "--out", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "scripted:baseline" in output
    assert "scripted:hardened" in output
    assert (tmp_path / "latest.json").exists()
    assert (tmp_path / "latest.md").exists()


def test_check_passes_on_a_fresh_run(capsys, tmp_path):
    assert main(["check", "--out", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "CHECK PASSED" in output


def test_check_rejects_a_missing_report(capsys, tmp_path):
    assert main(["check", "--report", str(tmp_path / "nope.json")]) == 2
    assert "report not found" in capsys.readouterr().out


def test_report_and_reports_commands(capsys, tmp_path):
    assert main(["demo", "--out", str(tmp_path)]) == 0
    capsys.readouterr()
    assert main(["report", "--report", str(tmp_path / "latest.json")]) == 0
    assert "# Hermes Redteam" in capsys.readouterr().out
    assert main(["reports", "--reports", str(tmp_path)]) == 0
    assert "core" in capsys.readouterr().out
