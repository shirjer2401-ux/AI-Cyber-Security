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
    report, tool_log = app_module.run_cti_agent("some cti text", "full_agent")
    assert report == "FINAL REPORT"
    assert len(tool_log) == 1
    assert tool_log[0]["tool"] == "validate_technique_id"
    assert tool_log[0]["result"]["valid"] is True


def test_unknown_tool_is_reported_not_crashed(app_module, monkeypatch):
    call = SimpleNamespace(id="1", function=SimpleNamespace(name="rm_rf", arguments="{}"))
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(tool_calls=[call]), _response(content="done")]))
    _, tool_log = app_module.run_cti_agent("x", "full_agent")
    assert "Unknown tool" in tool_log[0]["result"]["error"]


def test_baseline_mode_makes_no_tool_calls(app_module, monkeypatch):
    monkeypatch.setattr(app_module, "Groq", _fake_groq([_response(content="T1110.001")]))
    report, tool_log = app_module.run_cti_agent("x", "baseline")
    assert report == "T1110.001" and tool_log == []


def test_quote_check_note(app_module):
    text = "The attacker performed multiple failed SSH login attempts against the server."
    good = app_module.quote_check_note('"The attacker performed multiple failed SSH login attempts"', text)
    bad = app_module.quote_check_note('"The attacker deleted every log file on the host"', text)
    assert "all 1 quotes" in good
    assert "WARNING" in bad and "deleted every log file" in bad
    assert app_module.quote_check_note("no quotes here", text) == ""


def test_decision_is_logged_as_jsonl(app_module, monkeypatch, tmp_path):
    log = tmp_path / "experiments" / "analyst_decisions.jsonl"
    monkeypatch.setattr(app_module, "DECISIONS_LOG", log)
    app_module.log_analyst_decision("reject", "wrong tactic", "full_agent", "cti", "report")
    entry = json.loads(log.read_text(encoding="utf-8").strip())
    assert entry["decision"] == "reject" and entry["note"] == "wrong tactic" and entry["mode"] == "full_agent"


def test_chainlit_action_api_matches_installed_version():
    import chainlit as cl

    action = cl.Action(name="approve", payload={"value": "approve"}, label="Approve")
    assert action.name == "approve"
