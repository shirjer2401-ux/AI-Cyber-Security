"""Unit tests for mitre/mitre_tools.py. Run from the Project/ folder:  pytest tests -q"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mitre import mitre_tools as m


def ids(results):
    return [r["id"] for r in results]


def test_validate_existing_id_is_case_and_space_insensitive():
    res = m.validate_technique_id("  t1110 ")
    assert res["valid"] is True and res["id"] == "T1110" and res["name"] == "Brute Force"
    assert res["tactics"] == ["credential-access"]


def test_validate_unknown_id():
    res = m.validate_technique_id("T9999")
    assert res["valid"] is False and "not found" in res["error"]


def test_validate_bad_format_is_rejected():
    assert m.validate_technique_id("banana")["valid"] is False
    assert m.validate_technique_id("T11")["valid"] is False


def test_subtechnique_missing_but_parent_exists_is_reported():
    res = m.validate_technique_id("T1110.001")
    assert res["valid"] is False  # strict: sub-technique is not in the local file
    assert res["parent_technique_in_dataset"]["id"] == "T1110"


def test_subtechnique_without_parent_has_no_parent_info():
    res = m.validate_technique_id("T1059.001")
    assert res["valid"] is False and "parent_technique_in_dataset" not in res


def test_search_single_and_multi_word_queries():
    assert ids(m.search_mitre_by_keyword("brute force")) == ["T1110"]
    assert ids(m.search_mitre_by_keyword("password guessing")) == ["T1110"]
    assert ids(m.search_mitre_by_keyword("port scan")) == ["T1046"]
    assert ids(m.search_mitre_by_keyword("network service discovery")) == ["T1046"]


def test_search_no_match_and_stopword_only_queries():
    assert m.search_mitre_by_keyword("powershell") == []
    assert m.search_mitre_by_keyword("the of and") == []
    assert m.search_mitre_by_keyword("   ") == []


def test_search_respects_max_results():
    assert len(m.search_mitre_by_keyword("adversaries", max_results=1)) == 1


def test_get_tactic_techniques_accepts_spaces_and_case():
    assert ids(m.get_tactic_techniques("Credential Access")) == ["T1110"]
    assert ids(m.get_tactic_techniques("discovery")) == ["T1046"]
    assert m.get_tactic_techniques("execution") == []


def test_metadata_reports_version_and_coverage():
    meta = m.get_stix_metadata()
    assert meta["stix_spec_version"] == "2.1"
    assert meta["total_active_techniques"] == 2
    assert meta["technique_ids"] == ["T1046", "T1110"]
    assert "not in local dataset" in meta["coverage_note"]


def test_verify_quote_handles_whitespace_case_and_curly_quotes():
    text = "The attacker  ran a port scan\nacross the subnet. It\u2019s noisy."
    assert m.verify_quote_in_text("ran a PORT scan across the subnet", text)
    assert m.verify_quote_in_text("It's noisy", text)
    assert not m.verify_quote_in_text("ran a vulnerability scan", text)
    assert not m.verify_quote_in_text("", text)


def test_check_report_quotes_flags_invented_evidence():
    text = "The attacker performed multiple failed SSH login attempts against the server."
    report = (
        '| T1110 | "The attacker performed multiple failed SSH login attempts" | ok |\n'
        '| T1046 | "The attacker scanned every port on the network" | invented |\n'
        '| label | "NOT IN LOCAL DATASET" | short strings are ignored |'
    )
    res = m.check_report_quotes(report, text)
    assert [r["found"] for r in res] == [True, False]


def test_check_report_quotes_supports_ellipsis():
    text = "After gaining access, the threat actor ran a port scan across the internal subnet."
    report = '"After gaining access, the threat actor ... across the internal subnet."'
    assert m.check_report_quotes(report, text)[0]["found"] is True
