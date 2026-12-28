"""Runs the README sample inputs through analyst_app.py and saves the real outputs.

Usage (from the Project/ folder, with GROQ_API_KEY set in .env):
    python experiments/run_samples.py
Output: experiments/sample_outputs.md
"""
import importlib.util
import sys
from datetime import datetime
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

SAMPLES = [
    (
        "Brute force + PowerShell",
        "The attacker performed multiple failed SSH login attempts against the external server to guess the "
        "root password. Later, the adversary executed a PowerShell script to download additional payloads.",
        ["full_agent", "prompt_only", "baseline"],
    ),
    (
        "Port scan",
        "After gaining access, the threat actor ran a port scan across the internal subnet to identify open "
        "HTTP and RDP services.",
        ["full_agent"],
    ),
    (
        "Contradictory evidence",
        "The endpoint tool raised an alert for credential dumping from LSASS. The memory image of the same computer "
        "shows no access to LSASS, and the cause of the alert is still being investigated.",
        ["full_agent"],
    ),
]


def load_app():
    spec = importlib.util.spec_from_file_location("cti_analyst_app", PROJECT_ROOT / "app" / "agent" / "analyst_app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_all(app) -> str:
    lines = [f"# Sample outputs\n\nGenerated {datetime.now().isoformat(timespec='seconds')} "
             f"with model `{app.base.MODEL_NAME}`.\n"]
    for title, text, modes in SAMPLES:
        lines.append(f"## {title}\n\n**Input:**\n> {text}\n")
        for mode in modes:
            result = app.analyze_cti(text, mode)
            tool_log = result["tool_log"]
            lines.append(f"### Mode: `{mode}`\n")
            if tool_log:
                lines.append("Tools called: " + ", ".join(f"`{c['tool']}({c['args']})`" for c in tool_log) + "\n")
            lines.append(result["final_report"] + "\n")
            if result["repairs"]:
                lines.append("<details><summary>Raw model output before validation</summary>\n\n"
                             + result["raw_report"] + "\n\n</details>\n")
    return "\n".join(lines)


def main():
    app = load_app()
    out = PROJECT_ROOT / "experiments" / "sample_outputs.md"
    out.write_text(run_all(app), encoding="utf-8")
    print(f"Saved {out}")


if __name__ == "__main__":
    main()
