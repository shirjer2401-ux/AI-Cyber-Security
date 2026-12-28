# M5 end-to-end integration (Orian's part)

> **Status:** this was written before the merge. The analyst workflow is now part of `app/agent/app.py`, and `analyst_app.py` no longer exists. See the README for the current state.

M5 asks to *demonstrate the complete workflow, error handling and reproducible execution* (due 10 Jan 2027). This covers Orian's part of the role split: the STIX tools, the triage table with analyst review, and the evaluation. It only changes `analyst_app.py` and `report_validator.py` and adds files. `app.py`, `validator.py`, `run_eval.py` and Shir's M5 work (Docker, `describe_error`, input checks in `app.py`) are not touched, and the branch was tested together with them.

## The complete workflow in one command

```powershell
python experiments/run_workflow.py --demo
```

This runs offline, with no API key: input check, agent with the STIX tools, automatic validation, one correction round, the triage table, an analyst challenge, the agent's answer and the analyst decision with its reason. **The model answers in the demo are scripted by hand** (`experiments/workflow_demo/`) to show each step. They are not output of a real model.

With the real model (key in `.env`):

```powershell
python experiments/run_workflow.py --case ssh-guessing --challenge "Why not T1110.003?" --decision approve --note "the quote matches the description"
python experiments/run_workflow.py --replay experiments/workflow_runs/<run>
```

A live run records every model request and answer. `--replay` repeats it offline and checks that the report is identical (exit code 2 if not). The browser version is still `chainlit run app/agent/analyst_app.py`, with the same steps.

Each run folder in `experiments/workflow_runs/` holds `config.json` (model, git commit, dataset version and SHA-256, Python and package versions), `input.txt`, `groq_calls.jsonl`, `report.md`, `analysis.json` and `decisions.jsonl`.

## Error handling

| Situation | What happens |
| :--- | :--- |
| Empty report, or longer than 8,000 characters | Stopped before any API request, with a message |
| `GROQ_API_KEY` missing or rejected, model not available | A message that says what to fix in `.env` |
| Rate limit, timeout, no connection, Groq server error | A short message (with the wait time when Groq gives one). Details go to the terminal only |
| Correction round fails | The first report is kept, filtered, with a note that it could not be corrected |
| Challenge fails | The analyst sees why and can decide or challenge again |
| STIX file missing or damaged | The app does not start, and says how to rebuild the file |
| STIX file differs from the committed one | A warning that results are not comparable (checked against `data/enterprise-attack.json.sha256`) |
| Decision log cannot be written | The decision is shown so the analyst can copy it |
| Replay asks something that is not in the recording | Stopped with exit code 2: the prompt or the code changed |

## Fixed in M4

The validator fix for techniques discussed in the answer to an analyst challenge went to `orian-m4-my-part`, so it can be merged before M4. This branch builds on it.

## Tests

`pytest tests -q`: 109 tests, 13 of them new in `tests/test_workflow.py`. With Shir's M5 branch merged in, all 132 pass.

## Still to do (Orian)

1. Record one live run with the real model (`--case ...`) and commit its folder, as M5 evidence.
2. Run the abstention check: `python experiments/run_evaluation.py --abstention`.
3. Review the 38 test cases with Shir before the full evaluation (M6, 17 Jan).
4. Agree with Shir which app is the main one for the submission, and the order of the two merge requests.
