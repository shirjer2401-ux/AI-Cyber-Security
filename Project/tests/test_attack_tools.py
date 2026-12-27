"""Unit tests for mitre/attack_tools.py. Run from the Project/ folder:  pytest tests -q"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from mitre import attack_tools as m

MINI = Path(__file__).parent / "fixtures" / "stix-two-techniques.json"  # fixed 2-technique dataset (T1046, T1110)


def ids(results):
    return [r["id"] for r in results]


def test_validate_existing_id_is_case_and_space_insensitive():
    res = m.validate_technique_id("  t1110 ", stix_path=MINI)
    assert res["valid"] is True and res["id"] == "T1110" and res["name"] == "Brute Force"
    assert res["tactics"] == ["credential-access"]


def test_validate_unknown_id():
    res = m.validate_technique_id("T9999", stix_path=MINI)
    assert res["valid"] is False and "not found" in res["error"]


def test_validate_bad_format_is_rejected():
    assert m.validate_technique_id("banana", stix_path=MINI)["valid"] is False
    assert m.validate_technique_id("T11", stix_path=MINI)["valid"] is False


def test_subtechnique_missing_but_parent_exists_is_reported():
    res = m.validate_technique_id("T1110.001", stix_path=MINI)
    assert res["valid"] is False  # strict: sub-technique is not in the local file
    assert res["parent_technique_in_dataset"]["id"] == "T1110"


def test_subtechnique_without_parent_has_no_parent_info():
    res = m.validate_technique_id("T1059.001", stix_path=MINI)
    assert res["valid"] is False and "parent_technique_in_dataset" not in res


def test_search_single_and_multi_word_queries():
    assert ids(m.search_mitre_by_keyword("brute force", stix_path=MINI)) == ["T1110"]
    assert ids(m.search_mitre_by_keyword("password guessing", stix_path=MINI)) == ["T1110"]
    assert ids(m.search_mitre_by_keyword("port scan", stix_path=MINI)) == ["T1046"]
    assert ids(m.search_mitre_by_keyword("network service discovery", stix_path=MINI)) == ["T1046"]


def test_search_no_match_and_stopword_only_queries():
    assert m.search_mitre_by_keyword("powershell", stix_path=MINI) == []
    assert m.search_mitre_by_keyword("the of and", stix_path=MINI) == []
    assert m.search_mitre_by_keyword("   ", stix_path=MINI) == []


def test_search_respects_max_results():
    assert len(m.search_mitre_by_keyword("adversaries", max_results=1, stix_path=MINI)) == 1


def test_get_tactic_techniques_accepts_spaces_and_case():
    assert ids(m.get_tactic_techniques("Credential Access", stix_path=MINI)) == ["T1110"]
    assert ids(m.get_tactic_techniques("discovery", stix_path=MINI)) == ["T1046"]
    assert m.get_tactic_techniques("execution", stix_path=MINI) == []


def test_metadata_reports_version_and_coverage():
    meta = m.get_stix_metadata(MINI)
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


# --- Full Enterprise ATT&CK dataset ---

def test_full_dataset_reports_its_version():
    meta = m.get_stix_metadata()
    assert meta["attack_version"] == "20.1"
    assert meta["total_active_techniques"] == 706
    assert m.validate_technique_id("T1059.001")["name"] == "PowerShell"


def test_revoked_id_is_invalid_and_names_the_current_replacement():
    res = m.validate_technique_id("T1562.001")
    assert res["valid"] is False and res["status"] == "revoked"
    assert res["replacement"] == {"id": "T1685", "name": "Disable or Modify Tools"}


def test_every_replacement_is_an_active_technique():
    for info in m._load()["outdated"].values():
        if info["replacement"]:
            assert m.validate_technique_id(info["replacement"]["id"])["valid"] is True


def test_old_defense_evasion_tactic_name_still_works():
    found = m.get_tactic_techniques("Defense Evasion", max_results=999)
    assert {t for r in found for t in r["tactics"]} >= {"stealth", "defense-impairment"}


@pytest.mark.parametrize("query, expected", [
    ("port scan", "T1046"),
    ("failed SSH login attempts", "T1110"),
    ("password guessing", "T1110.001"),
    ("PowerShell script", "T1059.001"),
    ("download additional payloads", "T1105"),
    ("phishing email with malicious attachment", "T1566.001"),
    ("LSASS memory dump", "T1003.001"),
    ("scheduled task", "T1053.005"),
    ("registry run key", "T1547.001"),
    ("ransomware encrypted files", "T1486"),
    ("delete shadow copies", "T1490"),
    ("clear event logs", "T1685.005"),
    ("keylogger", "T1056.001"),
])
def test_search_finds_common_behaviors_in_top_five(query, expected):
    assert expected in ids(m.search_mitre_by_keyword(query))


def test_quote_check_ignores_typographic_characters():
    assert m.verify_quote_in_text("multiple failed\u202fSSH log\u2011in attempts", "Multiple failed SSH log-in attempts")
