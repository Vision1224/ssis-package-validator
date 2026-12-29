import json
import os

from ssis_validator.cli import main

SAMPLES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples")


def test_sarif_lists_every_finding_with_a_location(capsys):
    assert main([SAMPLES, "--format", "json"]) == 1
    expected = json.loads(capsys.readouterr().out)["summary"]["findings_total"]

    assert main([SAMPLES, "--format", "sarif"]) == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    rules = {rule["id"] for rule in run["tool"]["driver"]["rules"]}
    assert len(run["results"]) == expected
    for result in run["results"]:
        assert result["ruleId"] in rules
        assert result["level"] in {"error", "warning", "note"}
        place = result["locations"][0]["physicalLocation"]
        assert place["artifactLocation"]["uri"].endswith(".dtsx")
        assert place["region"]["startLine"] >= 1
