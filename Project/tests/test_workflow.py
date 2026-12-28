"""Tests for the end-to-end workflow script and the M5 error handling (no API key or network needed)."""
import asyncio
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import groq
import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(PROJECT_ROOT), str(PROJECT_ROOT / "experiments")]


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def workflow(monkeypatch, tmp_path):
    module = _load("run_workflow_under_test", PROJECT_ROOT / "experiments" / "run_workflow.py")
    monkeypatch.setattr(module, "RUNS_DIR", tmp_path / "runs")
    return module


@pytest.fixture()
def app():
    module = _load("cti_analyst_app_m5", PROJECT_ROOT / "app" / "agent" / "analyst_app.py")
    module.base.GROQ_API_KEY = "test-key"
    return module


def _run(workflow, monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["run_workflow.py", *argv])
    return workflow.main()


def _only_run(tmp_path) -> Path:
    runs = sorted((tmp_path / "runs").iterdir())
    return runs[-1]


def test_demo_runs_the_whole_workflow_offline(workflow, monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    assert _run(workflow, monkeypatch, "--demo") == 0
    run = _only_run(tmp_path)
    analysis = json.loads((run / "analysis.json").read_text(encoding="utf-8"))
    assert analysis["repairs"] == 1 and not analysis["raw_validation"]["passed"]
    assert [r["id"] for r in analysis["validation"]["confirmed"]] == ["T1110.001"]
    decision = json.loads((run / "decisions.jsonl").read_text(encoding="utf-8"))
    assert decision["decision"] == "approve" and decision["note"] and len(decision["challenges"]) == 1
    assert len((run / "groq_calls.jsonl").read_text(encoding="utf-8").splitlines()) == 4
    config = json.loads((run / "config.json").read_text(encoding="utf-8"))
    assert config["dataset_matches_commit"] and config["attack_version"]


def test_replay_of_a_recorded_run_is_identical(workflow, monkeypatch, tmp_path):
    assert _run(workflow, monkeypatch, "--demo") == 0
    first = _only_run(tmp_path)
    assert _run(workflow, monkeypatch, "--replay", str(first)) == 0
    second = _only_run(tmp_path)
    assert second != first
    assert (first / "report.md").read_text(encoding="utf-8") == (second / "report.md").read_text(encoding="utf-8")


def test_replay_stops_when_the_code_asks_something_else(workflow, monkeypatch, tmp_path):
    assert _run(workflow, monkeypatch, "--demo") == 0
    run = _only_run(tmp_path)
    calls = (run / "groq_calls.jsonl").read_text(encoding="utf-8").splitlines()
    first = json.loads(calls[0])
    first["messages"][0]["content"] = "a different system prompt"
    (run / "groq_calls.jsonl").write_text("\n".join([json.dumps(first)] + calls[1:]) + "\n", encoding="utf-8")
    assert _run(workflow, monkeypatch, "--replay", str(run)) == 2


def test_live_run_needs_a_written_reason(workflow, monkeypatch):
    with pytest.raises(SystemExit):
        _run(workflow, monkeypatch, "--case", "ssh-guessing", "--decision", "approve")


def test_unknown_case_is_a_clear_error(workflow, monkeypatch, capsys):
    assert _run(workflow, monkeypatch, "--case", "no-such-case", "--note", "x") == 1
    assert "No test case" in capsys.readouterr().err


@pytest.mark.parametrize("text, message", [("   ", "empty"), ("x" * 9000, "too long")])
def test_bad_input_is_stopped_before_any_request(app, monkeypatch, text, message):
    monkeypatch.setattr(app.base, "Groq", None)  # any request would fail
    with pytest.raises(ValueError, match=message):
        app.analyze_cti(text, "full_agent")


def test_missing_api_key_is_explained(app, monkeypatch):
    monkeypatch.setattr(app.base, "GROQ_API_KEY", None)
    with pytest.raises(ValueError, match="GROQ_API_KEY"):
        app.check_input("some text")


def test_rate_limit_message_says_when_to_try_again(app):
    request = httpx.Request("POST", "https://api.groq.com/openai/v1/chat/completions")
    response = httpx.Response(429, headers={"retry-after": "30"}, request=request)
    error = groq.RateLimitError("rate limited", response=response, body=None)
    assert "30 seconds" in app.describe_error(error)
    assert "terminal" in app.describe_error(KeyError("x"))


def test_failed_correction_round_keeps_the_filtered_report(app, monkeypatch):
    cti = "The attacker performed multiple failed SSH login attempts against the server."
    bad = ("| Behavior | Technique ID | Technique Name | Tactic | Evidence Quote |\n|---|---|---|---|---|\n"
           '| login | T1110 | Brute Force | Credential Access | "multiple failed SSH login attempts" |\n'
           '| scan | T1046 | Network Service Discovery | Discovery | "scanned all ports of the server" |')
    answers = [SimpleNamespace(choices=[SimpleNamespace(message=SimpleNamespace(content=bad, tool_calls=None))])]
    request = httpx.Request("POST", "https://api.groq.com")

    def create(**kwargs):
        if answers:
            return answers.pop(0)
        raise groq.APIConnectionError(request=request)

    monkeypatch.setattr(app.base, "Groq", lambda api_key=None: SimpleNamespace(chat=SimpleNamespace(
        completions=SimpleNamespace(create=create))))
    result = app.analyze_cti(cti, "full_agent")
    assert result["repair_error"] == "Could not connect to Groq. Check the internet connection."
    assert "T1046" not in result["final_report"].split("### Automatic validation")[0]


def test_missing_dataset_is_explained(app, monkeypatch):
    def missing():
        raise FileNotFoundError("enterprise-attack.json")

    monkeypatch.setattr(app, "get_stix_metadata", missing)
    with pytest.raises(ValueError, match="build_stix_dataset"):
        app.check_dataset()


def test_changed_dataset_is_detected(app, monkeypatch, tmp_path):
    assert app.check_dataset()["matches_commit"]
    wrong = tmp_path / "enterprise-attack.json.sha256"
    wrong.write_text("0" * 64 + "  enterprise-attack.json\n", encoding="utf-8")
    monkeypatch.setattr(app, "DATASET_HASH_FILE", wrong)
    assert not app.check_dataset()["matches_commit"]


def test_decision_is_shown_when_the_log_cannot_be_written(app, monkeypatch, tmp_path):
    sent = []

    class FakeMessage:
        def __init__(self, content):
            self.content = content

        async def send(self):
            sent.append(self.content)

    def fail(*args):
        raise PermissionError("read-only folder")

    monkeypatch.setattr(app.cl, "Message", FakeMessage)
    monkeypatch.setattr(app, "log_analyst_decision", fail)
    assert asyncio.run(app._save_decision("reject", "wrong technique", "text", {}, [])) is False
    assert "could not be saved" in sent[0] and "wrong technique" in sent[0]

