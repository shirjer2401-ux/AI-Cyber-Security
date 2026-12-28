"""Compares baseline, prompt_only and full_agent on data/evaluation/cases.jsonl.

Usage (from the Project/ folder, with GROQ_API_KEY set in .env):
    python experiments/run_evaluation.py --limit 2        # quick trial
    python experiments/run_evaluation.py                  # all cases, all modes
    python experiments/run_evaluation.py --abstention     # only cases with missing or conflicting evidence
    python experiments/run_evaluation.py --repeats 3      # also shows variation between runs
    python experiments/run_evaluation.py --cases data/cti_samples/m4_test_cases.json   # the 8 cases of run_eval.py
    python experiments/run_evaluation.py --resume experiments/runs/<run>   # continue a stopped run
    python experiments/run_evaluation.py --report experiments/runs/<run>   # recompute metrics, no API calls

Every run gets its own folder under experiments/runs/ and never overwrites an earlier one:
    config.json    model, prompts, versions and hashes needed to repeat the run
    cases.jsonl    copy of the test cases that were used
    results.jsonl  raw model output of every single run
    metrics.json, summary.md    computed from the files above
"""
import argparse
import hashlib
import importlib.metadata
import json
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import groq

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(PROJECT_ROOT), str(PROJECT_ROOT / "experiments")]

from metrics import compute_metrics, render_summary
from mitre.attack_tools import FULL_STIX_PATH, get_stix_metadata
from run_samples import load_app

CASES_PATH = PROJECT_ROOT / "data" / "evaluation" / "cases.jsonl"
RUNS_DIR = PROJECT_ROOT / "experiments" / "runs"
CODE_FILES = (
    "app/agent/app.py",
    "mitre/attack_tools.py", "mitre/report_validator.py", "mitre/validator.py",
)
MODES = ("baseline", "prompt_only", "full_agent")
MAX_WAIT_SECONDS = 300  # a longer wait means a daily limit: stop, and continue later with --resume
MAX_ATTEMPTS = 6


class StopRun(BaseException):
    """The run cannot continue now (bad key, daily limit). Results so far are already saved.

    Not an Exception, so that analyze_cti does not handle it as a failed correction round.
    """


class MeteredClient:
    """Groq client that waits for rate limits itself, so waiting is not counted as response time."""

    waited = 0.0
    tokens = 0

    def __init__(self, api_key=None):
        self._client = groq.Groq(api_key=api_key, max_retries=0)
        self.chat = self.completions = self

    @classmethod
    def reset(cls):
        cls.waited, cls.tokens = 0.0, 0

    def create(self, **kwargs):
        for attempt in range(1, MAX_ATTEMPTS + 1):
            started = time.perf_counter()
            try:
                response = self._client.chat.completions.create(**kwargs)
            except (groq.AuthenticationError, groq.PermissionDeniedError, groq.NotFoundError) as e:
                raise StopRun(f"Groq refused the request: {e}") from e
            except (groq.RateLimitError, groq.APIConnectionError, groq.InternalServerError) as e:
                headers = e.response.headers if isinstance(e, groq.APIStatusError) else {}
                try:
                    delay = float(headers.get("retry-after", "")) + 1
                except ValueError:
                    delay = 2.0 ** attempt
                if delay > MAX_WAIT_SECONDS:
                    raise StopRun(f"Rate limit asks to wait {delay / 60:.0f} minutes (probably a daily limit).") from e
                if attempt == MAX_ATTEMPTS:
                    raise
                print(f"    waiting {delay:.0f}s ({type(e).__name__})")
                time.sleep(delay)
                MeteredClient.waited += time.perf_counter() - started
                continue
            if response.usage:
                MeteredClient.tokens += response.usage.total_tokens
            return response


def file_hash(path: Path) -> str:
    """SHA-256 that does not depend on Windows/Linux line endings."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def read_jsonl(path: Path) -> list:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def load_cases(path: Path) -> list:
    """Reads cases.jsonl, or the JSON list used by run_eval.py (expected_full_dataset replaces its labels for the 10-technique file)."""
    if path.suffix == ".jsonl":
        return read_jsonl(path)
    return [
        {"id": c["id"], "category": c["category"], "text": c["text"], "optional": [], "note": "",
         "expected": c.get("expected_full_dataset") or [{"id": t, "also_accept": []} for t in c["expected_techniques"]]}
        for c in json.loads(path.read_text(encoding="utf-8"))
    ]


def write_text(path: Path, text: str):
    path.write_text(text, encoding="utf-8", newline="\n")


def git(*args) -> str:
    try:
        return subprocess.run(["git", *args], cwd=PROJECT_ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def fingerprint(app) -> dict:
    """What must stay the same for results to belong to one run."""
    return {
        "model": app.MODEL_NAME,
        "dataset_sha256": file_hash(FULL_STIX_PATH),
        "code_sha256": {name: file_hash(PROJECT_ROOT / name) for name in CODE_FILES},
    }


def create_run(app, args) -> Path:
    cases = [c for c in load_cases(args.cases) if not args.abstention or c.get("evidence")][: args.limit]
    if not cases:
        raise SystemExit("No matching test cases.")
    now = datetime.now(timezone.utc)
    run_id = f"{now:%Y%m%d-%H%M%S}_{app.MODEL_NAME.split('/')[-1]}"
    run_dir = RUNS_DIR / run_id
    run_dir.mkdir(parents=True)
    write_text(run_dir / "cases.jsonl", "".join(json.dumps(c, ensure_ascii=False) + "\n" for c in cases))
    config = {
        "run_id": run_id,
        "started_utc": now.isoformat(timespec="seconds"),
        **fingerprint(app),
        "cases_file": args.cases.name,
        "dataset": FULL_STIX_PATH.name,
        "attack_version": get_stix_metadata()["attack_version"],
        "temperature": 0.1,
        "max_repairs": app.MAX_REPAIRS,
        "modes": args.modes,
        "repeats": args.repeats,
        "case_ids": [c["id"] for c in cases],
        "system_prompts": {m: app.get_system_prompt(m, triage=True) for m in args.modes},
        "git_commit": git("rev-parse", "HEAD"),
        "git_dirty": git("status", "--porcelain", "--untracked-files=no") != "",
        "python": platform.python_version(),
        "groq_sdk": importlib.metadata.version("groq"),
    }
    write_text(run_dir / "config.json", json.dumps(config, indent=2, ensure_ascii=False) + "\n")
    return run_dir


def run_case(app, case: dict, mode: str, repeat: int) -> dict:
    record = {"case_id": case["id"], "mode": mode, "repeat": repeat, "text": case["text"], "error": None}
    MeteredClient.reset()
    started = time.perf_counter()
    try:
        result = app.analyze_cti(case["text"], mode)
        if result["repair_error"]:
            raise RuntimeError(f"Correction round failed: {result['repair_error']}")
    except StopRun:
        raise
    except Exception as e:
        record["error"] = f"{type(e).__name__}: {e}"
        return record
    record.update({
        "seconds": round(time.perf_counter() - started - MeteredClient.waited, 3),
        "waited_seconds": round(MeteredClient.waited, 3),
        "tokens": MeteredClient.tokens,
        "raw_report": result["raw_report"],
        "final_report": result["final_report"],
        "confirmed_ids": list(dict.fromkeys(r["id"] for r in result["validation"]["confirmed"])),
        "repairs": result["repairs"],
        "tool_log": result["tool_log"],
    })
    return record


def write_report(run_dir: Path):
    config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
    cases = {c["id"]: c for c in read_jsonl(run_dir / "cases.jsonl")}
    results_path = run_dir / "results.jsonl"
    # A failed run that was repeated after --resume is replaced by the later attempt
    latest = {(r["case_id"], r["mode"], r["repeat"]): r for r in (read_jsonl(results_path) if results_path.exists() else [])}
    records = list(latest.values())
    metrics = compute_metrics(records, cases)
    write_text(run_dir / "metrics.json", json.dumps(metrics, indent=2) + "\n")
    write_text(run_dir / "summary.md", render_summary(config, metrics, records, cases))
    print(f"Saved {run_dir / 'summary.md'}")


def execute(app, run_dir: Path) -> bool:
    """Runs whatever is missing in run_dir. Returns False if the run had to stop early."""
    config = json.loads((run_dir / "config.json").read_text(encoding="utf-8"))
    changed = [k for k, v in fingerprint(app).items() if config[k] != v]
    if changed:
        raise SystemExit(f"Cannot continue this run, these changed since it started: {', '.join(changed)}. Start a new run.")

    app.Groq = MeteredClient
    results_path = run_dir / "results.jsonl"
    done = {(r["case_id"], r["mode"], r["repeat"])
            for r in (read_jsonl(results_path) if results_path.exists() else []) if not r["error"]}
    # The modes alternate inside each case, so a slow period of the API affects all of them equally
    todo = [(case, mode, repeat) for repeat in range(1, config["repeats"] + 1)
            for case in read_jsonl(run_dir / "cases.jsonl") for mode in config["modes"]
            if (case["id"], mode, repeat) not in done]
    print(f"{run_dir.name}: {len(done)} runs done, {len(todo)} to go")
    with open(results_path, "a", encoding="utf-8", newline="\n") as f:
        for i, (case, mode, repeat) in enumerate(todo, 1):
            print(f"[{i}/{len(todo)}] {case['id']} / {mode} / run {repeat}")
            try:
                record = run_case(app, case, mode, repeat)
            except (StopRun, KeyboardInterrupt) as e:
                print(f"\nStopped: {e or 'interrupted'}\nContinue later with: "
                      f"python experiments/run_evaluation.py --resume \"{run_dir}\"")
                return False
            if record["error"]:
                print(f"    ERROR {record['error']}")
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
            f.flush()
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--modes", nargs="+", choices=MODES, default=list(MODES))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--cases", type=Path, default=CASES_PATH, help="test case file")
    parser.add_argument("--abstention", action="store_true", help="use only cases with missing or conflicting evidence")
    parser.add_argument("--limit", type=int, help="use only the first N cases")
    parser.add_argument("--resume", type=Path, metavar="RUN_DIR")
    parser.add_argument("--report", type=Path, metavar="RUN_DIR")
    args = parser.parse_args()

    if args.report:
        write_report(args.report.resolve())
        return
    app = load_app()
    if not app.GROQ_API_KEY:
        raise SystemExit("GROQ_API_KEY is missing. Set it in Project/.env")
    run_dir = args.resume.resolve() if args.resume else create_run(app, args)
    finished = execute(app, run_dir)
    write_report(run_dir)
    if not finished:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
