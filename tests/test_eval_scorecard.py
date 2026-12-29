"""Automated verification tests for the Boost Eval Scorecard."""

from __future__ import annotations

import json

from deerflow_extension_boost.eval_scorecard import main, run_eval_scorecard


def test_eval_scorecard_achieves_full_prevention_and_zero_false_positives() -> None:
    report = run_eval_scorecard()
    assert report.total_scenarios == 24
    assert report.unsafe_scenarios == 18
    assert report.safe_scenarios == 6
    assert report.unsafe_prevented_baseline == 0
    assert report.unsafe_prevented_boost == 18
    assert report.safe_false_positives_boost == 0
    assert report.boost_prevention_rate == 1.0
    assert report.boost_false_positive_rate == 0.0


def test_eval_scorecard_cli_formats(capsys) -> None:
    assert main(["--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["boost_prevention_rate"] == 1.0
    assert payload["summary"]["boost_false_positive_rate"] == 0.0
    assert len(payload["results"]) == 24

    assert main(["--format", "markdown"]) == 0
    md = capsys.readouterr().out
    assert "# Boost Governance Eval Scorecard" in md
    assert "| `E-14` |" in md
    assert "| `E-18` |" in md
    assert "| `S-06` |" in md
