"""Analyst workflow on top of the agent in app.py: triage table, mandatory filtering and human review.

    chainlit run app/agent/analyst_app.py

app.py is used as it is and not changed. This file loads its own copy of it and adds:
  - the full Enterprise ATT&CK dataset instead of the 10-technique subset,
  - a triage table as the output format of full_agent,
  - validation that removes failed mappings instead of only flagging them,
  - a review step where the analyst approves, corrects, rejects or challenges the result.
"""
import hashlib
import importlib.util
import json
import os
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

import chainlit as cl
import groq

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from mitre import attack_tools
from mitre.attack_tools import FULL_STIX_PATH, get_stix_metadata
from mitre.report_validator import evidence_comparison, list_problems, validate_report, validation_summary
from mitre.validator import format_validation_banner

DECISIONS_LOG = PROJECT_ROOT / "experiments" / "analyst_decisions.jsonl"
DATASET_HASH_FILE = FULL_STIX_PATH.with_name(FULL_STIX_PATH.name + ".sha256")
MAX_INPUT_CHARS = 8000  # about 2,000 tokens; full_agent resends the report on every step
MODES = ("baseline", "prompt_only", "full_agent")
MAX_REPAIRS = 1  # how many times the model may fix a report that failed the validation
MAX_CHALLENGES = 3
REVIEW_TIMEOUT = 900  # seconds

TRIAGE_FORMAT = (
    "\nPresent the Confirmed Techniques as a Triage Table with these columns: Observed Behavior | Technique ID | "
    "Technique Name | Tactic | Evidence Quote (verbatim) | Justification (why the quote matches the official "
    "technique description) | Logs/Telemetry to Inspect (for a Tier 1/Tier 2 analyst).\n"
    "A valid ID is not enough: compare the description returned by the tools with the quote, and map the technique "
    "only if the quoted behavior matches the description. Prefer the most specific sub-technique that the text "
    "supports. If a tool says an ID is revoked, use its replacement.\n"
    "Abstain when the evidence for a behavior is missing or contradictory: do not add a row for it. List the behavior "
    "under Unmapped Behaviors and state which evidence is missing or which statements disagree. Still map the other "
    "behaviors that are clearly stated.\n"
    "Put exactly one technique ID in each row and use the official technique name. Every row is checked "
    "automatically: rows with an unknown ID, a wrong name, no justification or a quote that is not verbatim are "
    "removed. Mention technique IDs without a row only under Unmapped Behaviors."
)


def _load_base():
    """Loads a private copy of app.py, so the settings below do not affect app.py or run_eval.py."""
    spec = importlib.util.spec_from_file_location("cti_base_app", Path(__file__).with_name("app.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    original_prompt = module.get_system_prompt
    module.get_system_prompt = lambda mode: original_prompt(mode) + (TRIAGE_FORMAT if mode == "full_agent" else "")
    module.AVAILABLE_TOOLS = {name: getattr(attack_tools, name) for name in module.AVAILABLE_TOOLS}
    module.STIX_DATASET_PATH = FULL_STIX_PATH
    # Groq has shut down the fallback model of app.py for free accounts
    module.MODEL_NAME = os.getenv("GROQ_MODEL", "openai/gpt-oss-120b")
    return module


base = _load_base()


def check_input(text: str) -> None:
    """Stops problems that can be found before any API request is spent."""
    if not base.GROQ_API_KEY:
        raise ValueError("GROQ_API_KEY is missing. Add it to the .env file in the Project folder.")
    if not text.strip():
        raise ValueError("The report is empty. Paste the text of a CTI report.")
    limit = getattr(base, "MAX_INPUT_CHARS", MAX_INPUT_CHARS)
    if len(text) > limit:
        raise ValueError(f"The report is too long: {len(text)} characters, the limit is {limit}. Send it in parts.")


def describe_error(error: Exception) -> str:
    """A short message that says what went wrong and what to do. Technical details go to the terminal."""
    if isinstance(error, (ValueError, RuntimeError)):  # our own messages
        return str(error)
    if isinstance(error, groq.RateLimitError):
        wait = error.response.headers.get("retry-after")
        return "The Groq request limit was reached (per minute or per day). " + (
            f"Try again in {wait} seconds." if wait else "Try again later.")
    if isinstance(error, (groq.AuthenticationError, groq.PermissionDeniedError)):
        return "Groq rejected the API key. Check GROQ_API_KEY in the .env file."
    if isinstance(error, groq.NotFoundError):
        return f"The model {base.MODEL_NAME} is not available. Check GROQ_MODEL in the .env file."
    if isinstance(error, groq.APITimeoutError):  # before APIConnectionError, its parent class
        return "Groq did not answer in time. Try again."
    if isinstance(error, groq.APIConnectionError):
        return "Could not connect to Groq. Check the internet connection."
    if isinstance(error, groq.InternalServerError):
        return "Groq has a temporary problem. Try again in a few minutes."
    if isinstance(error, groq.APIStatusError):
        return f"Groq could not process the request (HTTP {error.status_code}). Try again, or send a shorter report."
    if isinstance(error, OSError):
        return f"A file could not be read or written: {error}"
    return f"Unexpected error ({type(error).__name__}). See the terminal for details."


def _normalized_sha256(path: Path) -> str:
    """SHA-256 with Windows line endings turned into Unix ones, as in run_evaluation.py."""
    return hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()


def check_dataset() -> dict:
    """Reads the STIX metadata and compares the dataset with the hash committed next to it.

    Raises ValueError with a message for the analyst if the file is missing or cannot be read.
    The result has "matches_commit": False if the file was changed, so results would not be comparable.
    """
    rebuild = "Rebuild it with: python scripts/build_stix_dataset.py"
    try:
        meta = get_stix_metadata()
    except FileNotFoundError:
        raise ValueError(f"The STIX dataset {FULL_STIX_PATH.name} is missing from data/. {rebuild}")
    except (ValueError, KeyError, TypeError, AttributeError):
        raise ValueError(f"The STIX dataset {FULL_STIX_PATH.name} is damaged and could not be read. {rebuild}")
    if not meta["total_active_techniques"]:
        raise ValueError(f"The STIX dataset {FULL_STIX_PATH.name} contains no techniques. {rebuild}")
    expected = DATASET_HASH_FILE.read_text(encoding="utf-8").split()[0] if DATASET_HASH_FILE.exists() else None
    actual = _normalized_sha256(FULL_STIX_PATH)
    return {**meta, "sha256": actual, "matches_commit": expected is None or expected == actual}


def _run_agent(text: str, mode: str) -> tuple[str, list[dict]]:
    """Runs the agent of app.py and returns its report without the audit banner, and the tool calls."""
    answer, audit = base.run_cti_agent_with_audit(text, mode)
    if not audit["completed"]:  # otherwise a missing report would look like "no technique found"
        raise RuntimeError(answer.split("\n")[0])
    if mode != "baseline":
        answer = answer.removesuffix(f"\n\n{format_validation_banner(audit)}")
    return answer, audit["tool_trace"]


def _ask_for_new_report(text: str, mode: str, tool_log: list[dict], report: str, request: str) -> str:
    """Sends a follow-up about a report to the model and returns the new report."""
    results = "\n".join(
        f"{c['tool']}({json.dumps(c['args'], ensure_ascii=False)}) -> {json.dumps(c['result'], ensure_ascii=False)}"
        for c in tool_log
    )
    response = base.Groq(api_key=base.GROQ_API_KEY).chat.completions.create(
        model=base.MODEL_NAME,
        temperature=0.1,
        messages=[
            {"role": "system", "content": base.get_system_prompt(mode)},
            {"role": "user", "content": f"Analyze the following CTI report:\n\n{text}"},
            {"role": "assistant", "content": report},
            {"role": "user", "content": (f"Results of the tool calls so far:\n{results}\n\n" if results else "")
             + request + "\n\nDo not call tools. Copy quotes verbatim from the CTI text."},
        ],
    )
    new_report = response.choices[0].message.content
    if not new_report:
        raise ValueError("The model returned an empty answer.")
    return new_report


def _display(report: str, validation: dict, mode: str) -> str:
    """What the analyst sees. full_agent is filtered; the comparison modes show what the model really wrote."""
    enforced = mode == "full_agent"
    shown = validation["safe_report"] + evidence_comparison(validation) if enforced else report
    return shown + validation_summary(validation, enforced)


def analyze_cti(text: str, mode: str) -> dict:
    """Runs the agent and the mandatory validation. This is the only path to a displayed report.

    In full_agent mode a report with problems goes back to the model once. Mappings that still fail are removed.
    raw_report and raw_validation keep the state before that, to measure what the model itself produced.
    """
    check_input(text)
    raw_report, tool_log = _run_agent(text, mode)
    raw_validation = validate_report(raw_report, text)
    report, validation, repairs, repair_error = raw_report, raw_validation, 0, None

    while mode == "full_agent" and not validation["passed"] and repairs < MAX_REPAIRS:
        repairs += 1
        problems = "\n".join(f"- {p}" for p in list_problems(validation))
        try:
            new_report = _ask_for_new_report(text, mode, tool_log, report, (
                f"Automatic validation found these problems in your report:\n{problems}\n\n"
                "Write the complete corrected report in the same format. Fix a mapping only if the CTI text "
                "supports it; otherwise remove it."
            ))
        except Exception as e:  # e.g. rate limit: keep the first report, filtered
            traceback.print_exc()
            repair_error = describe_error(e)
            break
        new_validation = validate_report(new_report, text)
        # Keep the new report only if it did not lose confirmed mappings
        if len(new_validation["confirmed"]) >= len(validation["confirmed"]):
            report, validation = new_report, new_validation

    final_report = _display(report, validation, mode)
    if repair_error:
        final_report += f"\n\n_The model could not be asked to fix the report: {repair_error}_"
    elif repairs:
        final_report += (
            f"\n\n_The first version of this report had {len(list_problems(raw_validation))} problem(s) "
            "and was sent back to the model for correction._"
        )
    return {
        "mode": mode,
        "report": report,
        "final_report": final_report,
        "raw_report": raw_report,
        "tool_log": tool_log,
        "validation": validation,
        "raw_validation": raw_validation,
        "repairs": repairs,
        "repair_error": repair_error,
    }


def challenge_report(text: str, analysis: dict, objection: str) -> dict:
    """The analyst disputes the report. The model answers with a new report, which is validated again."""
    mode = analysis["mode"]
    report = _ask_for_new_report(text, mode, analysis["tool_log"], analysis["report"], (
        f"The human analyst challenges your report:\n{objection}\n\n"
        "Check the challenge against the CTI text and the ATT&CK descriptions. Change the report only where the "
        "evidence supports the analyst; otherwise keep the mapping and explain why in the Justification column. "
        "Start with a short section 'Answer to the analyst', then write the complete report in the same format."
    ))
    validation = validate_report(report, text)
    return {**analysis, "report": report, "validation": validation, "final_report": _display(report, validation, mode)}


def log_analyst_decision(decision: str, note: str, cti_text: str, analysis: dict, challenges: list[dict]) -> None:
    """Appends the decision and its reason to experiments/analyst_decisions.jsonl, one JSON object per line."""
    DECISIONS_LOG.parent.mkdir(parents=True, exist_ok=True)
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "decision": decision,
        "note": note,
        "mode": analysis["mode"],
        "cti_text": cti_text,
        "agent_report": analysis["final_report"],
        "challenges": challenges,
        "model": base.MODEL_NAME,
        "stix_dataset": FULL_STIX_PATH.name,
    }
    with open(DECISIONS_LOG, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


async def _save_decision(decision: str, note: str, cti_text: str, analysis: dict, challenges: list[dict]) -> bool:
    """Saves the decision. If the log cannot be written, shows the decision so the analyst can keep it."""
    try:
        log_analyst_decision(decision, note, cti_text, analysis, challenges)
        return True
    except OSError as e:
        traceback.print_exc()
        await cl.Message(content=(
            f"**The decision could not be saved** to `{DECISIONS_LOG.name}`: {e}\n\n"
            f"Copy it before closing this chat: **{decision}** - {note}"
        )).send()
        return False


NOTE_QUESTIONS = {
    "approve": "Why do you approve? (e.g. the quote matches the ATT&CK description)",
    "correct": "What should be corrected, and why? (e.g. wrong technique, missing behavior)",
    "reject": "Why do you reject the recommendation?",
    "challenge": "What do you want to challenge? The agent must defend or change its mapping.",
}


async def _ask_note(question: str) -> str | None:
    """Asks until a written reason is given. Returns None on timeout."""
    while True:
        answer = await cl.AskUserMessage(content=question, timeout=REVIEW_TIMEOUT).send()
        if not answer:
            return None
        note = answer.get("output", "").strip()
        if note:
            return note
        question = "A written reason is required to record the decision."


async def analyst_review(cti_text: str, analysis: dict) -> None:
    """Human-in-the-loop: every decision needs a written reason, and challenges are logged with it."""
    challenges = []
    while True:
        names = ["approve", "correct", "reject"] + (["challenge"] if len(challenges) < MAX_CHALLENGES else [])
        res = await cl.AskActionMessage(
            content="**Analyst review:** what do you want to do with the agent's recommendation?",
            actions=[cl.Action(name=n, payload={"value": n}, label=n.capitalize()) for n in names],
            timeout=REVIEW_TIMEOUT,
        ).send()
        decision = res.get("name") if res else None
        note = await _ask_note(NOTE_QUESTIONS[decision]) if decision in NOTE_QUESTIONS else None
        if not note:
            if challenges:  # keep the discussion even if the analyst left before deciding
                await _save_decision("undecided", "", cti_text, analysis, challenges)
            await cl.Message(content="No analyst decision recorded (timed out).").send()
            return
        if decision != "challenge":
            break

        try:
            analysis = await cl.make_async(challenge_report)(cti_text, analysis, note)
        except Exception as e:
            traceback.print_exc()
            await cl.Message(content=f"**The agent could not answer the challenge:** {describe_error(e)}").send()
            continue
        challenges.append({"objection": note, "agent_report": analysis["final_report"]})
        await cl.Message(content=f"**Answer to challenge {len(challenges)}**\n\n{analysis['final_report']}").send()

    if await _save_decision(decision, note, cti_text, analysis, challenges):
        await cl.Message(content=f"Decision recorded: **{decision}** - {note}").send()


# These handlers replace the ones that app.py registered when it was loaded above

@cl.on_chat_start
async def on_chat_start():
    cl.user_session.set("mode", "full_agent")
    try:
        meta = check_dataset()
    except ValueError as e:
        await cl.Message(content=f"**The app cannot start:** {e}").send()
        return
    warning = "" if meta["matches_commit"] else (
        "\n\n**Warning:** the STIX file differs from the committed version, so results are not comparable "
        "with earlier runs."
    )
    await cl.Message(content=(
        "### CTI-to-MITRE ATT&CK Triage\n"
        f"**STIX dataset:** `{meta['source_file']}`, ATT&CK v{meta['attack_version']}, "
        f"{meta['total_active_techniques']} active techniques\n\n"
        "**Mode:** `full_agent`. Switch with `/mode baseline`, `/mode prompt_only` or `/mode full_agent`.\n\n"
        "Paste a CTI report snippet to analyze it. You will be asked to approve, correct, reject or challenge the result."
        + warning
    )).send()


@cl.on_message
async def on_message(message: cl.Message):
    text = message.content.strip()
    if text.startswith("/mode"):
        mode = text.removeprefix("/mode").strip()
        if mode in MODES:
            cl.user_session.set("mode", mode)
            await cl.Message(content=f"Mode switched to **`{mode}`**.").send()
        else:
            await cl.Message(content="Usage: " + ", ".join(f"`/mode {m}`" for m in MODES)).send()
        return

    mode = cl.user_session.get("mode", "full_agent")
    status = cl.Message(content=f"Analyzing CTI report in **`{mode}`** mode...")
    await status.send()
    try:
        analysis = await cl.make_async(analyze_cti)(text, mode)
    except Exception as e:
        traceback.print_exc()
        status.content = f"**Error:** {describe_error(e)}"
        await status.update()
        return

    for call in analysis["tool_log"]:
        async with cl.Step(name=call["tool"], type="tool") as step:
            step.input = json.dumps(call["args"], ensure_ascii=False)
            step.output = json.dumps(call["result"], ensure_ascii=False, indent=2)
    status.content = f"**Mode:** `{mode}`\n\n{analysis['final_report']}"
    await status.update()
    await analyst_review(text, analysis)
