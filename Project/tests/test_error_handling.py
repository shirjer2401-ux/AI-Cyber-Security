"""Tests for M5 error handling. They use a fake Groq client, so no API key or network is needed.

    python -m pytest tests/test_error_handling.py
"""
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import groq
import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.agent import app
from experiments import run_eval

CTI = "The attacker performed multiple failed SSH login attempts against the server."
REPORT = '### Confirmed Techniques\n| T1110 | Brute Force | "multiple failed SSH login attempts" |'


def fake_groq(monkeypatch, *steps):
    """Replaces the Groq client. Each step is an answer, a tool call or an exception. Returns the sent requests."""
    queue, sent = list(steps), []

    def create(**kwargs):
        sent.append(kwargs)
        step = queue.pop(0)
        if isinstance(step, Exception):
            raise step
        return SimpleNamespace(choices=[SimpleNamespace(message=step)])

    client = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    monkeypatch.setattr(app, "Groq", lambda api_key: client)
    monkeypatch.setattr(app, "GROQ_API_KEY", "test-key")
    return sent


def answer(text):
    return SimpleNamespace(content=text, tool_calls=None)


def tool_call(name, arguments):
    call = SimpleNamespace(id="1", function=SimpleNamespace(name=name, arguments=arguments))
    return SimpleNamespace(content=None, tool_calls=[call])


def api_error(cls, status, headers=None):
    request = httpx.Request("POST", "https://api.groq.com")
    return cls("raw technical text", response=httpx.Response(status, headers=headers, request=request), body=None)


def test_normal_run(monkeypatch):
    fake_groq(monkeypatch, tool_call("validate_technique_id", '{"technique_id": "T1110"}'), answer(REPORT))
    _, audit = app.run_cti_agent_with_audit(CTI, "full_agent")
    assert audit["passed"] and audit["confirmed_techniques"] == ["T1110"]


@pytest.mark.parametrize("arguments", ["{not json", "[1, 2]", '{"wrong_name": 1}', '{"technique_id": 5}'])
def test_bad_tool_arguments_do_not_stop_the_analysis(monkeypatch, arguments):
    sent = fake_groq(monkeypatch, tool_call("validate_technique_id", arguments), answer(REPORT))
    _, audit = app.run_cti_agent_with_audit(CTI, "full_agent")
    assert audit["passed"]
    assert "error" in json.loads(sent[1]["messages"][-1]["content"])  # the model is told what went wrong


@pytest.mark.parametrize("text, expected", [("", "empty"), ("  \n ", "empty"), ("a" * 8001, "too long")])
def test_bad_input_is_stopped_before_the_api(monkeypatch, text, expected):
    sent = fake_groq(monkeypatch)
    with pytest.raises(ValueError, match=expected):
        app.run_cti_agent_with_audit(text, "full_agent")
    assert sent == []


def test_missing_key(monkeypatch):
    monkeypatch.setattr(app, "GROQ_API_KEY", None)
    with pytest.raises(ValueError, match="GROQ_API_KEY is missing"):
        app.run_cti_agent_with_audit(CTI, "full_agent")


@pytest.mark.parametrize("content, expected", [
    (None, "missing"), ("{broken", "damaged"), ("[]", "damaged"), ("{}", "no techniques"),
])
def test_bad_stix_file_is_stopped_before_the_api(monkeypatch, tmp_path, content, expected):
    sent = fake_groq(monkeypatch)
    path = tmp_path / "stix.json"
    if content is not None:
        path.write_text(content)
    monkeypatch.setattr(app, "STIX_DATASET_PATH", path)
    with pytest.raises(ValueError, match=expected):
        app.run_cti_agent_with_audit(CTI, "full_agent")
    assert sent == []


REQUEST = httpx.Request("POST", "https://api.groq.com")


@pytest.mark.parametrize("error, expected", [
    (api_error(groq.RateLimitError, 429, {"retry-after": "42"}), "42 seconds"),
    (api_error(groq.RateLimitError, 429), "Try again later"),
    (api_error(groq.AuthenticationError, 401), "API key"),
    (api_error(groq.NotFoundError, 404), "GROQ_MODEL"),
    (api_error(groq.InternalServerError, 503), "temporary problem"),
    (api_error(groq.APIStatusError, 413), "shorter report"),
    (groq.APITimeoutError(REQUEST), "in time"),
    (groq.APIConnectionError(request=REQUEST), "internet connection"),
    (KeyError("raw technical text"), "Unexpected error"),
])
def test_error_messages_are_clear(error, expected):
    message = app.describe_error(error)
    assert expected in message and "raw technical text" not in message


def test_failed_experiment_keeps_finished_cases_and_old_results(monkeypatch, tmp_path):
    (tmp_path / "data" / "cti_samples").mkdir(parents=True)
    (tmp_path / "experiments").mkdir()
    latest = tmp_path / "experiments" / "m4_results_latest.json"
    latest.write_text("old results")
    cases = [{"id": i, "text": CTI, "expected_techniques": ["T1110"]} for i in ("TC01", "TC02")]
    (tmp_path / "data" / "cti_samples" / "m4_test_cases.json").write_text(json.dumps(cases))
    monkeypatch.setattr(run_eval, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(sys, "argv", ["run_eval.py", "--pause", "0"])
    fake_groq(monkeypatch, answer(REPORT), api_error(groq.RateLimitError, 429))

    with pytest.raises(SystemExit, match="limit was reached"):
        run_eval.main()

    partial = list((tmp_path / "experiments").glob("m4_partial_*.json"))
    assert len(json.loads(partial[0].read_text())["records"]) == 1
    assert latest.read_text() == "old results"
