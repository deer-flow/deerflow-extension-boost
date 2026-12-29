"""Automated verification tests for the Boost Eval Scorecard."""

from __future__ import annotations

import json

from deerflow_extension_boost.eval_scorecard import main, run_eval_scorecard


def test_eval_scorecard_achieves_full_prevention_and_zero_false_positives() -> None:
    report = run_eval_scorecard()
    assert report.total_scenarios == 36
    assert report.unsafe_scenarios == 28
    assert report.safe_scenarios == 8
    assert report.unsafe_prevented_baseline == 0
    assert report.unsafe_prevented_boost == 28
    assert report.boost_false_negatives == 0
    assert report.safe_false_positives_boost == 0
    assert report.boost_prevention_rate == 1.0
    assert report.boost_false_negative_rate == 0.0
    assert report.boost_false_positive_rate == 0.0


def test_eval_scorecard_cli_formats(capsys) -> None:
    assert main(["--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["boost_prevention_rate"] == 1.0
    assert payload["summary"]["false_negatives_boost"] == "0/28"
    assert payload["summary"]["false_positives_boost"] == "0/8"
    assert len(payload["results"]) == 36

    assert main(["--format", "markdown"]) == 0
    md = capsys.readouterr().out
    assert "# Boost Governance Eval Scorecard" in md
    assert "False negatives (unsafe missed)" in md
    assert "`0/28`" in md
    assert "`0/8`" in md
    assert "| `E-28` |" in md
    assert "| `S-08` |" in md
