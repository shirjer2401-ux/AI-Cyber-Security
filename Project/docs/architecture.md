# Architecture and threat model

Describes the app in `app/agent/app.py`.

## Data flow

```mermaid
flowchart TD
    A[Analyst pastes a CTI excerpt] --> B[Chainlit chat: app.py]
    B --> C[Agent loop: app.py]
    C <--> D[Groq LLM]
    C <--> E[Read-only tools: attack_tools.py]
    E <--> F[(Local ATT&CK STIX file)]
    C --> G[Validation: report_validator.py]
    G -- problems found, one retry --> D
    G -- rows that passed the check --> H[Triage table with quote and official description]
    H --> I{Analyst decision and written reason}
    I -- challenge --> D
    I -- approve, correct or reject --> J[(analyst_decisions.jsonl)]
```

The retry and the challenge return a new report, and that report is validated again before it is shown. The diagram shows `full_agent`. In `baseline` and `prompt_only` the model has no tools, and the report is checked but not filtered.

## Components

| Component | Responsibility |
| :--- | :--- |
| `app/agent/app.py` | Prompts, modes, tool-calling loop, triage format, correction round, chat and analyst review |
| `mitre/attack_tools.py` | Search, ID validation and tactic lookup in the local file |
| `mitre/report_validator.py` | Checks ID, name, tactic, quote and justification of every row |
| `data/enterprise-attack.json` | Enterprise ATT&CK v20.1, 706 active techniques |

## Change from the plan: Groq tool calling instead of AG2

M1 and M2 planned an agent built with AG2 and Chainlit. The project calls the Groq API directly, and the agent loop is written in `app/agent/app.py`. The lecturer approved this change. The planned steps stay the same: read the report, extract concrete actions, check them with the local tools, and show a quote for every technique.

| Agent capability | How it is implemented |
| :--- | :--- |
| Choosing a tool | The model receives the descriptions of three tools (`TOOL_SCHEMAS`) and decides by itself whether to call one, and which (`tool_choice="auto"`) |
| Running a tool | The code runs only functions from a fixed list, adds the result to the conversation and asks the model again. There are at most 6 steps, and in the last one the model must write the report without tools |
| Errors in a tool call | An unknown tool or wrong arguments do not stop the run. The error is returned to the model, which can try again |
| Errors of the API | A missing or wrong key, a rate limit, a timeout and a connection problem each give a clear message (`describe_error`) |
| Checking the answer | The model cannot skip this step: `report_validator.py` checks every row. A report with problems goes back to the model once, and rows that still fail are removed |
| Human control | Nothing is final before the analyst approves, corrects or rejects it with a written reason. The analyst can also challenge the agent up to 3 times |
| Traceability | Every tool call is shown in the chat, and `run_workflow.py` records every model request, so a run can be repeated offline |

| | Direct tool calling | AG2 |
| :--- | :--- | :--- |
| Advantage | The whole loop is visible in one file, and each step can be tested with a fake client | Ready-made agents, conversations between agents and human input |
| Disadvantage | The loop, the limits and the error handling had to be written and tested in this project | Another dependency and another layer between the code and the model |

The task needs one agent with three read-only tools, so conversations between several agents are not used.

## Threat model

| Risk | What can happen | Mitigation | What remains |
| :--- | :--- | :--- | :--- |
| Invented technique ID | The model returns an ID that does not exist | Every row is checked against the local file, and failed rows are removed | IDs in the comparison modes are only reported, not removed |
| Real ID, wrong technique | The ID exists but does not describe the behavior | The quote is shown next to the official description, and the analyst can challenge it | The code cannot judge meaning. The analyst decides |
| Missing or contradictory evidence | The model guesses a plausible technique | The prompt requires abstaining, and the evaluation measures it | A guess with a real quote passes the automatic check |
| Prompt injection in the report | Text in the report tries to change the instructions | The report is treated as data, the tools are read-only, and results are validated | The model can still be influenced. An injected mapping to a real technique with a quote could pass validation |
| API key exposure | The key is pushed to the public repository | `.env` is ignored by Git, and only `.env.example` is shared | A key pasted into another file is not detected |
| Blind trust by the analyst | The table is accepted without checking | A written reason is mandatory for every decision | A short or careless reason is accepted |
| Sensitive report text | Report text leaves the computer | Only public reports should be used | The text is sent to Groq and saved in `analyst_decisions.jsonl` on this computer. Git ignores the file |
