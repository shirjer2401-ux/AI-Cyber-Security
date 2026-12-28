"""Runs the complete analyst workflow from the command line, without the browser.

The steps are the same as in the Chainlit app (app/agent/app.py): input checks, the agent with
its STIX tools, mandatory validation, one correction round, the triage table, optional challenges and
the analyst decision with its written reason.

Usage (from the Project/ folder):
    python experiments/run_workflow.py --demo
        Offline, no API key. The model answers are scripted (experiments/workflow_demo/), not real.
    python experiments/run_workflow.py --case ssh-guessing --decision approve --note "quote matches"
        Real model (GROQ_API_KEY in .env). Every model answer is recorded.
    python experiments/run_workflow.py --text "..." --challenge "Why not T1110?" --decision correct --final "T1110.001" --note "..."
    python experiments/run_workflow.py --replay experiments/workflow_runs/<run>
        Repeats a recorded run offline and checks that the result is identical.

Every run gets its own folder under experiments/workflow_runs/:
    config.json        model, git commit, dataset version and hash, Python and package versions
    input.txt          the CTI text
    groq_calls.jsonl   every model request (messages) and answer, in order, for replay
    report.md          what the analyst sees, including challenge answers
    analysis.json      reports and validation results before and after filtering
    decisions.jsonl    the analyst decision with its reason
Exit code 0 means the workflow finished, 1 a handled error, 2 a replay that did not match.
"""
import argparse
import importlib.metadata
import json
import platform
import subprocess
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(PROJECT_ROOT), str(PROJECT_ROOT / "experiments")]

from run_samples import load_app

CASES_PATH = PROJECT_ROOT / "data" / "evaluation" / "cases.jsonl"
RUNS_DIR = PROJECT_ROOT / "experiments" / "workflow_runs"
DEMO_DIR = PROJECT_ROOT / "experiments" / "workflow_demo"
DECISIONS = ("approve", "correct", "reject")


class ReplayMismatch(Exception):
    """The code asked the model something that the recording does not hold."""


def _plain(value):
    """JSON-safe copy of a request, so it can be written and compared."""
    return json.loads(json.dumps(value, ensure_ascii=False, default=lambda o: getattr(o, "__dict__", str(o))))


def _answer_to_dict(response) -> dict:
    msg = response.choices[0].message
    calls = [{"id": c.id, "name": c.function.name, "arguments": c.function.arguments} for c in (msg.tool_calls or [])]
    return {"content": msg.content, "tool_calls": calls}


def _answer_from_dict(answer: dict):
    calls = [SimpleNamespace(id=c["id"], type="function", function=SimpleNamespace(name=c["name"], arguments=c["arguments"]))
             for c in answer.get("tool_calls") or []] or None
    msg = SimpleNamespace(content=answer.get("content"), tool_calls=calls, role="assistant")
    return SimpleNamespace(choices=[SimpleNamespace(message=msg)], usage=None)


def recording_client(log: list):
    """A Groq client class that passes requests on and keeps every request and answer."""
    import groq

    class RecordingClient:
        def __init__(self, api_key=None):
            self._client = groq.Groq(api_key=api_key)
            self.chat = SimpleNamespace(completions=self)

        def create(self, **kwargs):
            response = self._client.chat.completions.create(**kwargs)
            log.append({"messages": _plain(kwargs.get("messages", [])), "answer": _answer_to_dict(response)})
            return response

    return RecordingClient


def replay_client(recorded: list, log: list):
    """A Groq client class that answers from a recording, in order, and checks each request."""
    queue = list(recorded)

    class ReplayClient:
        def __init__(self, api_key=None):
            self.chat = SimpleNamespace(completions=self)

        def create(self, **kwargs):
            if not queue:
                raise ReplayMismatch("The code made more model requests than the recording holds.")
            entry = queue.pop(0)
            messages = _plain(kwargs.get("messages", []))
            if "messages" in entry and messages != entry["messages"]:
                raise ReplayMismatch(f"Request {len(log) + 1} differs from the recording (prompt or code changed).")
            log.append({"messages": messages, "answer": entry["answer"]})
            return _answer_from_dict(entry["answer"])

    return ReplayClient


def _git(*args) -> str:
    try:
        return subprocess.run(["git", *args], cwd=PROJECT_ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def _version(package: str) -> str:
    try:
        return importlib.metadata.version(package)
    except importlib.metadata.PackageNotFoundError:
        return "not installed"


def _write(path: Path, text: str):
    path.write_text(text, encoding="utf-8", newline="\n")


def load_case(case_id: str) -> str:
    for line in CASES_PATH.read_text(encoding="utf-8").splitlines():
        case = json.loads(line)
        if case["id"] == case_id:
            return case["text"]
    raise ValueError(f"No test case with id {case_id!r} in {CASES_PATH.name}.")


def run_workflow(app, text: str, mode: str, challenges: list, decision: str, note: str, run_dir: Path,
                 corrected: list | None = None) -> dict:
    """The same path as the Chainlit app, with the analyst's answers given in advance."""
    analysis = app.analyze_cti(text, mode)
    shown = [f"# Report ({mode})\n\n{analysis['final_report']}\n"]
    history = []
    for objection in challenges:
        analysis = app.challenge_report(text, analysis, objection)
        history.append({"objection": objection, "agent_report": analysis["final_report"]})
        shown.append(f"## Challenge {len(history)}\n\n> {objection}\n\n{analysis['final_report']}\n")
    app.DECISIONS_LOG = run_dir / "decisions.jsonl"
    app.log_analyst_decision(decision, note, text, analysis, history, corrected)
    final = app.format_final(app.final_techniques(decision, analysis, corrected))
    shown.append(f"## Analyst decision\n\n**{decision}** - {note}\n\nFinal techniques after analyst review: {final}\n")
    _write(run_dir / "report.md", "\n".join(shown))
    _write(run_dir / "analysis.json", json.dumps(_plain({k: analysis[k] for k in (
        "mode", "raw_report", "report", "raw_validation", "validation", "repairs", "repair_error", "tool_log")}),
        indent=2, ensure_ascii=False) + "\n")
    return analysis


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--demo", action="store_true", help="offline run with scripted model answers")
    source.add_argument("--case", help="id of a test case in data/evaluation/cases.jsonl")
    source.add_argument("--text", help="CTI text to analyze")
    source.add_argument("--replay", type=Path, metavar="RUN_DIR", help="repeat a recorded run offline")
    parser.add_argument("--mode", choices=("baseline", "prompt_only", "full_agent"), default="full_agent")
    parser.add_argument("--challenge", action="append", default=[], help="an objection to send to the agent")
    parser.add_argument("--decision", choices=DECISIONS, default="approve")
    parser.add_argument("--note", help="the analyst's written reason (required)")
    parser.add_argument("--final", help="with --decision correct: the right technique IDs, or none")
    args = parser.parse_args()

    app = load_app()
    if args.demo or args.replay:
        source_dir = DEMO_DIR if args.demo else args.replay
        try:
            plan = json.loads((source_dir / "config.json").read_text(encoding="utf-8"))
            recorded = [json.loads(l) for l in (source_dir / "groq_calls.jsonl").read_text(encoding="utf-8").splitlines() if l]
            text = (source_dir / "input.txt").read_text(encoding="utf-8")
        except (OSError, ValueError) as e:
            print(f"Error: cannot read the recording in {source_dir}: {e}", file=sys.stderr)
            return 1
        mode, challenges = plan["mode"], plan["challenges"]
        decision, note, corrected = plan["decision"], plan["note"], plan.get("corrected")
        app.GROQ_API_KEY = app.GROQ_API_KEY or "offline-replay"
        app.MODEL_NAME = plan["model"]
    else:
        if not args.note or not args.note.strip():
            parser.error("--note is required: every analyst decision needs a written reason")
        try:
            text = load_case(args.case) if args.case else args.text
        except ValueError as e:
            print(f"Error: {e}", file=sys.stderr)
            return 1
        mode, challenges, decision, note = args.mode, args.challenge, args.decision, args.note.strip()
        corrected = None
        if (decision == "correct") != (args.final is not None):
            parser.error("--final is required with --decision correct, and only there")
        if decision == "correct":
            corrected, problem = app.parse_technique_ids(args.final)
            if problem:
                parser.error(f"--final: {problem}")

    try:
        dataset = app.check_dataset()
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    if not dataset["matches_commit"]:
        print("Warning: the STIX file differs from the committed version.", file=sys.stderr)

    calls: list = []
    app.Groq = replay_client(recorded, calls) if (args.demo or args.replay) else recording_client(calls)

    now = datetime.now(timezone.utc)
    kind = "demo" if args.demo else "replay" if args.replay else "live"
    run_dir = RUNS_DIR / f"{now:%Y%m%d-%H%M%S}_{kind}"
    n = 1
    while run_dir.exists():  # two runs in the same second never share a folder
        n += 1
        run_dir = RUNS_DIR / f"{now:%Y%m%d-%H%M%S}_{kind}-{n}"
    run_dir.mkdir(parents=True)
    config = {
        "run": kind,
        "started_utc": now.isoformat(timespec="seconds"),
        "replay_of": str(args.replay) if args.replay else ("workflow_demo (scripted answers)" if args.demo else None),
        "model": app.MODEL_NAME,
        "temperature": 0.1,
        "mode": mode,
        "challenges": challenges,
        "decision": decision,
        "note": note,
        "corrected": corrected,
        "dataset": dataset["source_file"],
        "attack_version": dataset["attack_version"],
        "dataset_sha256": dataset["sha256"],
        "dataset_matches_commit": dataset["matches_commit"],
        "git_commit": _git("rev-parse", "HEAD"),
        "git_dirty": _git("status", "--porcelain", "--untracked-files=no") not in ("", "unknown"),
        "python": platform.python_version(),
        "packages": {p: _version(p) for p in ("groq", "chainlit")},
    }
    _write(run_dir / "config.json", json.dumps(config, indent=2, ensure_ascii=False) + "\n")
    _write(run_dir / "input.txt", text)

    status = 0
    try:
        analysis = run_workflow(app, text, mode, challenges, decision, note, run_dir, corrected)
    except Exception as e:
        status = 2 if isinstance(e, ReplayMismatch) else 1
        traceback.print_exc(file=open(run_dir / "error.txt", "w", encoding="utf-8"))
        print(f"Error: {app.describe_error(e) if not isinstance(e, ReplayMismatch) else e}", file=sys.stderr)
        analysis = None
    finally:
        _write(run_dir / "groq_calls.jsonl", "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in calls))

    if analysis is not None:
        print((run_dir / "report.md").read_text(encoding="utf-8"))
        if args.replay and (args.replay / "report.md").exists():
            same = (args.replay / "report.md").read_text(encoding="utf-8") == (run_dir / "report.md").read_text(encoding="utf-8")
            print("Replay matches the recorded report." if same else "Replay differs from the recorded report.")
            status = 0 if same else 2
    shown = run_dir.relative_to(PROJECT_ROOT) if run_dir.is_relative_to(PROJECT_ROOT) else run_dir
    print(f"Run folder: {shown}")
    return status


if __name__ == "__main__":
    sys.exit(main())
