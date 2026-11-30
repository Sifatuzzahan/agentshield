import json
from pathlib import Path

from agentshield.cli import main
from agentshield.rules import RULES

ROOT = Path(__file__).resolve().parent.parent
BAD = str(ROOT / "examples" / "vulnerable-mcp.json")
GOOD = str(ROOT / "examples" / "safe-mcp.json")


def test_exit_codes(capsys):
    assert main(["scan", GOOD]) == 0
    assert main(["scan", BAD]) == 1
    assert main(["scan", BAD, "--fail-on", "never"]) == 0
    assert main(["scan", BAD, "--min-severity", "critical", "--fail-on", "critical"]) == 1
    assert main(["scan", "does-not-exist.json"]) == 2


def test_json_output(capsys):
    main(["scan", BAD, "--format", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["grade"] == "F"
    assert data["findings"] and data["tool"] == "agentshield"


def test_sarif_output(capsys):
    main(["scan", BAD, "--format", "sarif"])
    data = json.loads(capsys.readouterr().out)
    run = data["runs"][0]
    assert data["version"] == "2.1.0"
    assert len(run["tool"]["driver"]["rules"]) == len(RULES)
    assert run["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_markdown_and_html_output(capsys):
    main(["scan", BAD, "--format", "markdown"])
    assert "| Severity |" in capsys.readouterr().out
    main(["scan", BAD, "--format", "html"])
    out = capsys.readouterr().out
    assert "<!DOCTYPE html>" in out and "AgentShield report" in out
    assert "<IMPORTANT>" not in out  # user-controlled text must be HTML-escaped


def test_output_file(tmp_path, capsys):
    target = tmp_path / "out" / "report.html"
    assert main(["scan", BAD, "-f", "html", "-o", str(target), "--fail-on", "never"]) == 0
    assert target.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")


def test_ignore_rule(capsys):
    main(["scan", BAD, "--format", "json", "--ignore", "AS003"])
    data = json.loads(capsys.readouterr().out)
    assert "AS003" not in {f["rule_id"] for f in data["findings"]}
    assert main(["scan", BAD, "--ignore", "AS999"]) == 2


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert all(rule_id in out for rule_id in RULES)


def test_no_arguments_prints_help(capsys):
    assert main([]) == 0
    assert "usage:" in capsys.readouterr().out


def test_readme_documents_every_rule():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for rule_id in RULES:
        assert rule_id in readme
