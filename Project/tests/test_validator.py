"""Tests for the automatic check and what it tells the analyst. No API key needed."""
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.agent.app import mark_as_proposed
from mitre.validator import format_validation_banner, validate_response

STIX = PROJECT_ROOT / "data" / "enterprise-attack-mini.json"
CTI = "The attacker ran a port scan across the internal network."
HEADER = "## Confirmed Techniques\n| Technique ID | Name | Quote |\n|---|---|---|\n"


def check(row):
    report = validate_response(CTI, HEADER + row, STIX)
    return report, format_validation_banner(report)


def test_wrong_technique_with_a_real_quote_is_not_presented_as_verified():
    report, banner = check(f'| T1003 | OS Credential Dumping | "{CTI}" |')
    assert report["passed"]  # the ID and quote are real: only a person can see that the mapping is wrong
    assert "WAITING FOR ANALYST REVIEW" in banner
    assert CTI in banner and "Adversaries may attempt to dump credentials" in banner


def test_invented_quote_and_unknown_id_are_reported_as_problems():
    for row in ('| T1046 | Scan | "The attacker deleted every file" |', f'| T9999 | Fake | "{CTI}" |'):
        report, banner = check(row)
        assert not report["passed"] and "PROBLEMS FOUND" in banner
        assert report["review_items"] == []


def test_abstention_also_waits_for_the_analyst():
    _, banner = check("| None | - | - |")
    assert "NO TECHNIQUE MAPPED - WAITING FOR ANALYST REVIEW" in banner


def test_quote_formatting_is_removed_in_the_comparison():
    report, _ = check('| **T1046** | Scan | “The attacker ran a **port scan** across the internal network.” |')
    assert report["review_items"][0]["quote"] == CTI


def test_model_heading_is_not_shown_as_confirmed():
    shown = mark_as_proposed(HEADER)
    assert "Confirmed" not in shown and "Proposed Techniques (not reviewed yet)" in shown
