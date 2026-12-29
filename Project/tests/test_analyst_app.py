"""Tests for the agent loop with a fake Groq client (no API key or network needed)."""
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


@pytest.fixture()
def app_module(monkeypatch):
    spec = importlib.util.spec_from_file_location("cti_app", PROJECT_ROOT / "app" / "agent" / "app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "GROQ_API_KEY", "test-key")
    return module


def _response(content=None, tool_calls=None):
    return SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=content, tool_calls=tool_calls))])


def _fake_groq(responses):
    queue = list(responses)

    class FakeClient:
        def __init__(self, api_key=None):
            self.chat = SimpleNamespace(completions=SimpleNamespace(create=lambda **kw: queue.pop(0)))

    return FakeClient


def test_full_agent_returns_report_and_tool_log(app_module, monkeypatch):
    call = SimpleNamespace(
        id="1", function=SimpleNamespace(name="validate_technique_id", arguments=json.dumps({"technique_id": "T1110"}))
    )
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(tool_calls=[call]), _response(content="FINAL REPORT")]))
    report, tool_log = app_module._run_agent("some cti text", "full_agent")
    assert report == "FINAL REPORT"
    assert len(tool_log) == 1
    assert tool_log[0]["tool"] == "validate_technique_id"
    assert tool_log[0]["result"]["valid"] is True


def test_unknown_tool_is_reported_not_crashed(app_module, monkeypatch):
    call = SimpleNamespace(id="1", function=SimpleNamespace(name="rm_rf", arguments="{}"))
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(tool_calls=[call]), _response(content="done")]))
    _, tool_log = app_module._run_agent("x", "full_agent")
    assert "Unknown tool" in tool_log[0]["result"]["error"]


def test_baseline_mode_makes_no_tool_calls(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content="T1110.001")]))
    report, tool_log = app_module._run_agent("x", "baseline")
    assert report == "T1110.001" and tool_log == []


CTI = "The attacker performed multiple failed SSH login attempts against the server."
HEADER = "| Behavior | Technique ID | Technique Name | Tactic | Evidence Quote |\n|---|---|---|---|---|\n"
GOOD = HEADER + '| login | T1110 | Brute Force | Credential Access | "multiple failed SSH login attempts" |'
BAD = GOOD + '\n| scan | T1046 | Network Service Discovery | Discovery | "scanned all ports of the server" |'


def test_failed_report_is_repaired_by_the_model(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content=BAD), _response(content=GOOD)]))
    result = app_module.analyze_cti(CTI, "full_agent")
    assert result["repairs"] == 1 and result["validation"]["passed"]
    assert result["raw_report"] == BAD and not result["raw_validation"]["passed"]
    assert "sent back to the model" in result["final_report"]


def test_mapping_that_still_fails_after_repair_is_removed(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content=BAD), _response(content=BAD)]))
    result = app_module.analyze_cti(CTI, "full_agent")
    table = result["final_report"].split("### Automatic validation")[0]
    assert "T1110" in table and "T1046" not in table
    assert "1 mapping(s) passed the automatic check and wait for analyst review, 1 removed" in result["final_report"]


def test_repair_failure_still_shows_a_filtered_report(app_module, monkeypatch):
    # Only one response is queued, so the repair request raises an error
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content=BAD)]))
    result = app_module.analyze_cti(CTI, "full_agent")
    assert "T1046" not in result["final_report"].split("### Automatic validation")[0]
    assert "could not be asked" in result["final_report"]


def test_repair_that_loses_confirmed_mappings_is_ignored(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content=BAD), _response(content="Sorry.")]))
    result = app_module.analyze_cti(CTI, "full_agent")
    assert [r["id"] for r in result["validation"]["confirmed"]] == ["T1110"]


@pytest.mark.parametrize("mode", ["baseline", "prompt_only"])
def test_comparison_modes_are_validated_but_not_filtered_or_repaired(app_module, monkeypatch, mode):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content=BAD)]))
    result = app_module.analyze_cti(CTI, mode)
    assert result["final_report"].startswith(BAD) and result["repairs"] == 0
    assert "shown unfiltered" in result["final_report"] and "scanned all ports" in result["final_report"]


def test_decision_is_logged_as_jsonl(app_module, monkeypatch, tmp_path):
    log = tmp_path / "experiments" / "analyst_decisions.jsonl"
    monkeypatch.setattr(app_module, "DECISIONS_LOG", log)
    app_module.log_analyst_decision("reject", "wrong tactic", "cti", {"mode": "full_agent", "final_report": "report"}, [])
    entry = json.loads(log.read_text(encoding="utf-8").strip())
    assert entry["decision"] == "reject" and entry["note"] == "wrong tactic" and entry["mode"] == "full_agent"


def test_chainlit_action_api_matches_installed_version():
    import chainlit as cl

    action = cl.Action(name="approve", payload={"value": "approve"}, label="Approve")
    assert action.name == "approve"


def test_m4_experiment_setup_is_the_default():
    """run_eval.py must keep the 10-technique dataset and the M4 prompts."""
    from app.agent import app as original

    assert original.STIX_DATASET_PATH.name == "enterprise-attack-mini.json"
    assert "Triage Table" not in original.get_system_prompt("full_agent")


@pytest.mark.parametrize("mode", ["prompt_only", "full_agent"])
def test_audit_banner_of_app_py_is_not_part_of_the_report(app_module, monkeypatch, mode):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content=GOOD)]))
    assert app_module.analyze_cti(CTI, mode)["raw_report"] == GOOD


def test_only_full_agent_gets_the_triage_format(app_module):
    assert "Triage Table" in app_module.get_system_prompt("full_agent", triage=True)
    assert "Triage Table" not in app_module.get_system_prompt("baseline", triage=True)


def test_challenge_answer_is_validated_again(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content=GOOD), _response(content=BAD)]))
    result = app_module.analyze_cti(CTI, "full_agent")
    answer = app_module.challenge_report(CTI, result, "Was there a port scan?")
    assert "T1046" not in answer["final_report"].split("### Does the evidence")[0]
    assert [r["id"] for r in answer["validation"]["rejected"]] == ["T1046"]


def _review(app_module, monkeypatch, buttons, notes):
    """Runs analyst_review with scripted clicks and notes. Returns the logged decisions and messages."""
    import asyncio

    buttons, notes, logged, sent = iter(buttons), iter(notes), [], []

    def ask(answers, key):
        class Ask:
            def __init__(self, **kwargs):
                pass

            async def send(self):
                value = next(answers)
                return None if value is None else {key: value}
        return Ask

    class Message:
        def __init__(self, content):
            sent.append(content)

        async def send(self):
            pass

    monkeypatch.setattr(app_module.cl, "AskActionMessage", ask(buttons, "name"))
    monkeypatch.setattr(app_module.cl, "AskUserMessage", ask(notes, "output"))
    monkeypatch.setattr(app_module.cl, "Message", Message)

    def make_async(func):
        async def run(*args):
            return func(*args)
        return run

    monkeypatch.setattr(app_module.cl, "make_async", make_async)
    monkeypatch.setattr(app_module, "challenge_report", lambda text, analysis, note: {**analysis, "final_report": "NEW"})
    monkeypatch.setattr(app_module, "log_analyst_decision", lambda d, n, t, a, c, *rest: logged.append((d, n, t, a["final_report"], c)))
    asyncio.run(app_module.analyst_review("cti", {"mode": "full_agent", "final_report": "OLD"}))
    return logged, sent


def test_decision_requires_a_written_reason(app_module, monkeypatch):
    logged, _ = _review(app_module, monkeypatch, ["reject"], ["  ", "wrong technique"])
    assert logged == [("reject", "wrong technique", "cti", "OLD", [])]


def test_challenge_is_answered_and_logged_with_the_final_decision(app_module, monkeypatch):
    logged, sent = _review(app_module, monkeypatch, ["challenge", "approve"], ["why T1110?", "convinced"])
    assert logged == [("approve", "convinced", "cti", "NEW", [{"objection": "why T1110?", "agent_report": "NEW"}])]
    assert any("Answer to challenge 1" in s for s in sent)


def test_nothing_is_logged_when_the_analyst_does_not_answer(app_module, monkeypatch):
    logged, sent = _review(app_module, monkeypatch, [None], [])
    assert logged == [] and "timed out" in sent[-1]


@pytest.mark.parametrize("mode", ["baseline", "full_agent"])
def test_missing_report_is_an_error_and_not_an_empty_result(app_module, monkeypatch, mode):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content="")]))
    with pytest.raises(RuntimeError, match="No response"):
        app_module.analyze_cti(CTI, mode)


def test_both_strict_modes_get_the_same_abstention_rule(app_module):
    for mode in ("prompt_only", "full_agent"):
        assert app_module.ABSTAIN_RULE in app_module.get_system_prompt(mode, triage=True)
    assert app_module.ABSTAIN_RULE not in app_module.get_system_prompt("baseline", triage=True)


def test_challenge_gives_the_model_the_real_technique_name(app_module):
    entries = app_module._official_entries("Why not T1110.003 or T9999?")
    assert "T1110.003 Password Spraying" in entries and "T9999 was not found" in entries
    assert app_module._official_entries("Are you sure?") == ""


def test_final_techniques_follow_the_human_decision(app_module):
    analysis = {"validation": {"confirmed": [{"id": "T1046"}]}}
    assert app_module.final_techniques("approve", analysis, None) == [{"id": "T1046", "name": "Network Service Discovery"}]
    assert app_module.final_techniques("reject", analysis, None) == []
    assert [t["id"] for t in app_module.final_techniques("correct", analysis, ["T1110.001"])] == ["T1110.001"]
    assert app_module.final_techniques("correct", analysis, None) is None  # list not given
    assert app_module.final_techniques("undecided", analysis, None) is None


def test_corrected_list_accepts_only_active_techniques(app_module):
    assert app_module.parse_technique_ids("t1110.001, T1046 and T1046") == (["T1110.001", "T1046"], "")
    assert app_module.parse_technique_ids(" None ") == ([], "")
    for wrong in ("Password Guessing", "T9999", "T1562.001"):  # no ID, invented, revoked
        assert app_module.parse_technique_ids(wrong)[1]


def test_correction_asks_again_until_the_ids_are_real(app_module, monkeypatch):
    logged, sent = _review(app_module, monkeypatch, ["correct"], ["wrong technique", "T9999", "T1046"])
    assert len(logged) == 1 and "T1046 Network Service Discovery" in sent[-1]


def test_html_line_breaks_are_not_shown_as_text(app_module):
    shown = app_module.mark_as_proposed("**Confirmed Techniques**\n| auth.log<br>• IDS<BR/>x |\n| next |")
    assert shown == "**Proposed Techniques (not reviewed yet)**\n| auth.log • IDS x |\n| next |"
