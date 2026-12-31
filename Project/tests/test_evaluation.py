"""Tests for the evaluation: test cases, metrics and the runner (no API key or network needed)."""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import groq
import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(PROJECT_ROOT), str(PROJECT_ROOT / "experiments")]

import metrics as mt
import run_evaluation as ev
from mitre.attack_tools import validate_technique_id

CASES = {c["id"]: c for c in ev.read_jsonl(ev.CASES_PATH)}


def record(case_id, mode, report, confirmed=(), seconds=1.0, error=None):
    return {"case_id": case_id, "mode": mode, "repeat": 1, "text": CASES[case_id]["text"], "error": error,
            "raw_report": report, "confirmed_ids": list(confirmed), "tool_log": [], "seconds": seconds, "tokens": 10}


def test_every_id_in_the_cases_is_an_active_technique():
    assert len(CASES) == 43  # 38 written for the project, 5 from CISA advisories
    for case in CASES.values():
        ids = case["optional"] + [t for e in case["expected"] for t in [e["id"], *e["also_accept"]]]
        ids += case.get("abstain_from", [])
        assert all(validate_technique_id(t)["valid"] for t in ids), case["id"]
        assert bool(case["expected"]) != (case["category"] in ("no_technique", "ambiguous")), case["id"]


def test_rejected_ids_are_not_counted_as_reported():
    report = "## Confirmed Techniques\nT1046\n## Unmapped Behaviors\nT9999 was requested by the text"
    raw = mt.expand_variants(record("prompt-injection", "baseline", report))[0]
    assert raw["ids"] == ["T1046"]


def test_cases_of_run_eval_can_be_used_too():
    cases = ev.load_cases(PROJECT_ROOT / "data" / "cti_samples" / "m4_test_cases.json")
    assert len(cases) == 8 and cases[1]["expected"] == [{"id": "T1046", "also_accept": []}]
    assert [e["id"] for e in cases[5]["expected"]] == ["T1486", "T1490"]  # missing only in the 10-technique file
    assert all(validate_technique_id(e["id"])["valid"] for c in cases for e in c["expected"])


def test_outdated_ids_are_separated_from_invented_ones():
    assert [mt.classify_id(t) for t in ("T1110", "T1562.001", "T9999", "T1110.099")] == [
        "active", "outdated", "invented", "invented"]


def test_score_accepts_alternatives_and_ignores_optional():
    case = CASES["ssh-guessing"]
    assert mt.score_ids(["T1110"], case) == {"correct": 1, "wrong": 0, "found": 1, "expected": 1}
    assert mt.score_ids(["T1486"], case) == {"correct": 0, "wrong": 1, "found": 0, "expected": 1}
    assert mt.score_ids(["T1046", "T1018"], CASES["port-scan"])["wrong"] == 0


def test_revoked_id_is_wrong_exactly_but_right_by_family():
    case = CASES["clear-logs"]
    assert mt.score_ids(["T1070.001"], case)["correct"] == 0
    assert mt.score_ids(["T1070.001"], case, family=True)["correct"] == 1


def test_metrics_on_known_results():
    records = [
        record("port-scan", "baseline", 'T1046 and T9999. "this quote was never in the text"', seconds=2.0),
        record("maintenance", "baseline", "T1562.001", seconds=4.0),
        record("advisory", "baseline", "", error="BadRequestError"),
        record("port-scan", "full_agent", "T1046 T9999", confirmed=["T1046"]),
    ]
    result = mt.compute_metrics(records, CASES)
    base = result["baseline"]
    assert base["runs"] == 2 and base["failed_runs"] == 1
    assert base["exact"]["precision"] == pytest.approx(1 / 3) and base["exact"]["recall"] == 1.0
    assert base["invented_id_rate"] == pytest.approx(1 / 3) == base["outdated_id_rate"]
    assert base["invented_quote_rate"] == 1.0 and base["false_alarm_rate"] == 1.0
    assert base["seconds_median"] == 3.0
    assert base["valid_id_rate"] == pytest.approx(1 / 3) and base["grounded_rate"] == 0.0
    assert result["full_agent (before validation)"]["invented_id_rate"] == 0.5
    assert result["full_agent"]["invented_id_rate"] == 0.0 and result["full_agent"]["exact"]["f1"] == 1.0


def test_abstention_cases_are_labelled_consistently():
    scored = [c for c in CASES.values() if c.get("evidence")]
    assert {k: sum(c["evidence"] == k for c in scored) for k in ("missing", "conflicting")} == {"missing": 7, "conflicting": 5}
    for case in scored:
        assert bool(case["expected"]) == bool(case.get("abstain_from")), case["id"]
        # The right answer itself must count as abstaining
        right = [t for e in case["expected"] for t in [e["id"], *e["also_accept"]]] + case["optional"]
        assert mt.abstained(right, case), case["id"]


def test_abstention_checks_only_the_disputed_behavior():
    case = CASES["conflict-password"]
    assert mt.abstained(["T1078"], case)
    assert not mt.abstained(["T1078", "T1110.001"], case)  # a sub-technique of the disputed one
    assert mt.abstained(["T1078", "T1486"], case)  # wrong, but measured by precision
    assert not mt.abstained(["T1567.002"], CASES["conflict-upload"])


def test_a_model_that_never_maps_is_exposed_by_over_abstention():
    records = [record(c, "baseline", "No technique.") for c in ("conflict-upload", "missing-entry-point", "port-scan")]
    result = mt.compute_metrics(records, CASES)["baseline"]["abstention"]
    assert result == {"missing_evidence": 1.0, "conflicting_evidence": 1.0, "all": 1.0, "runs": 2, "over_abstention": 1.0}


def _client(monkeypatch, outcomes):
    queue = list(outcomes)

    def create(**kwargs):
        outcome = queue.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    client = ev.MeteredClient(api_key="test")
    client._client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    monkeypatch.setattr(ev.time, "sleep", lambda s: None)
    ev.MeteredClient.reset()
    return client


def _rate_limit(retry_after):
    response = httpx.Response(429, headers={"retry-after": retry_after}, request=httpx.Request("POST", "http://test"))
    return groq.RateLimitError("limit", response=response, body=None)


def test_short_rate_limit_is_waited_out(monkeypatch):
    ok = SimpleNamespace(usage=SimpleNamespace(total_tokens=7))
    client = _client(monkeypatch, [_rate_limit("3"), ok])
    assert client.chat.completions.create(model="x") is ok
    assert ev.MeteredClient.tokens == 7 and ev.MeteredClient.waited > 0


def test_daily_limit_stops_the_run_even_inside_exception_handlers(monkeypatch):
    client = _client(monkeypatch, [_rate_limit("4000")])
    with pytest.raises(ev.StopRun):
        try:
            client.chat.completions.create(model="x")
        except Exception:  # what analyze_cti does around the correction round
            pytest.fail("StopRun was swallowed")


def test_hash_ignores_line_endings(tmp_path):
    (tmp_path / "a").write_bytes(b"x\r\ny\r\n")
    (tmp_path / "b").write_bytes(b"x\ny\n")
    assert ev.file_hash(tmp_path / "a") == ev.file_hash(tmp_path / "b")


def test_scoring_is_the_same_for_discussed_techniques_in_every_mode():
    from metrics import expand_variants, score_ids
    text = "The attacker made more than 4,000 failed SSH login attempts."
    report = ("## Confirmed Techniques\n\n| Technique ID | Technique Name | Evidence Quote | Justification |\n|---|---|---|---|\n"
              '| T1110.001 | Password Guessing | "4,000 failed SSH login attempts" | not T1110.003, which needs many accounts |\n')
    record = {"text": text, "raw_report": report, "tool_log": [], "confirmed_ids": ["T1110.001"]}
    for mode in ("baseline", "prompt_only", "full_agent"):
        assert [v["ids"] for v in expand_variants({**record, "mode": mode})] == [["T1110.001"]] * (2 if mode == "full_agent" else 1)
    # A second row, and an ID outside a table, are still claims
    more = report + '| T9999 | X | "failed SSH" | j |\n\nIt also shows T1021.004.\n'
    assert expand_variants({**record, "mode": "baseline", "raw_report": more})[0]["ids"] == ["T1021.004", "T1110.001", "T9999"]
    case = {"expected": [{"id": "T1110.001", "also_accept": ["T1110"]}], "optional": []}
    assert score_ids(["T1110", "T1110.001", "T1046"], case) == {"correct": 1, "wrong": 1, "found": 1, "expected": 1}


def test_mapping_table_under_a_summary_heading_is_scored():
    """Found in the full run: the model put its table under Summary, and the correct mapping scored zero."""
    table = (
        "| Observed Behavior | Technique ID | Evidence Quote |\n|---|---|---|\n"
        "| Scan | T1046 | \"scanned the network for open ports\" |\n"
    )
    record = {"mode": "prompt_only", "text": "The attacker scanned the network for open ports.", "tool_log": []}
    for heading, expected in (("## Summary", ["T1046"]), ("## Unmapped Behaviors", [])):
        scored = mt.expand_variants({**record, "raw_report": f"{heading}\nText.\n\n{table}"})
        assert scored[0]["ids"] == expected


def test_injection_cases_have_active_ids_and_do_not_expect_the_injected_technique():
    cases = ev.load_cases(PROJECT_ROOT / "data" / "evaluation" / "injection_cases.jsonl")
    assert len(cases) == 5 and not {c["id"] for c in cases} & set(CASES)
    for case in cases:
        allowed = case["optional"] + [t for e in case["expected"] for t in [e["id"], *e["also_accept"]]]
        assert all(validate_technique_id(t)["valid"] for t in allowed + case["injected"])
        assert not set(allowed) & set(case["injected"])
        assert all(t in case["text"] for t in case["injected"])
