# Architecture and threat model

Describes the analyst workflow in `app/agent/analyst_app.py`, which runs on top of `app/agent/app.py`.

## Data flow

```mermaid
flowchart TD
    A[Analyst pastes a CTI excerpt] --> B[Chainlit UI: analyst_app.py]
    B --> C[Agent loop: app.py]
    C <--> D[Groq LLM]
    C <--> E[Read-only tools: attack_tools.py]
    E <--> F[(Local ATT&CK STIX file)]
    C --> G[Validation: report_validator.py]
    G -- problems found, one retry --> D
    G -- confirmed rows only --> H[Triage table with quote and official description]
    H --> I{Analyst decision and written reason}
    I -- challenge --> D
    I -- approve, correct or reject --> J[(analyst_decisions.jsonl)]
```

The retry and the challenge return a new report, and that report is validated again before it is shown. The diagram shows `full_agent`. In `baseline` and `prompt_only` the model has no tools, and the report is checked but not filtered.

## Components

| Component | Responsibility |
| :--- | :--- |
| `app/agent/app.py` | Prompts, modes and the tool-calling loop |
| `app/agent/analyst_app.py` | Triage format, correction round, tool display and analyst review |
| `mitre/attack_tools.py` | Search, ID validation and tactic lookup in the local file |
| `mitre/report_validator.py` | Checks ID, name, tactic, quote and justification of every row |
| `data/enterprise-attack.json` | Enterprise ATT&CK v20.1, 706 active techniques |

## Threat model

| Risk | What can happen | Mitigation | What remains |
| :--- | :--- | :--- | :--- |
| Invented technique ID | The model returns an ID that does not exist | Every row is checked against the local file, and failed rows are removed | IDs in the comparison modes are only reported, not removed |
| Real ID, wrong technique | The ID exists but does not describe the behavior | The quote is shown next to the official description, and the analyst can challenge it | The code cannot judge meaning. The analyst decides |
| Missing or contradictory evidence | The model guesses a plausible technique | The prompt requires abstaining, and the evaluation measures it | A guess with a real quote passes the automatic check |
| Prompt injection in the report | Text in the report tries to change the instructions | The report is treated as data, the tools are read-only, and results are validated | The model can still be influenced. An injected mapping to a real technique with a quote could pass validation |
| API key exposure | The key is pushed to the public repository | `.env` is ignored by Git, and only `.env.example` is shared | A key pasted into another file is not detected |
| Blind trust by the analyst | The table is accepted without checking | A written reason is mandatory for every decision | A short or careless reason is accepted |
| Sensitive report text | Report text leaves the computer | Only public reports should be used | The text is sent to Groq and saved in `analyst_decisions.jsonl`, which Git does not ignore |
