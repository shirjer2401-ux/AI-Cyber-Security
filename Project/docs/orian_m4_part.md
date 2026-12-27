# M4 proposal: STIX tools, triage, analyst review and evaluation (Orian's part)

This is a proposal for review. It only adds files. `app.py`, the prompts, `validator.py`, `run_eval.py`, the saved results and the README are unchanged, and `analyst_app.py` uses them as they are.

The scope follows the role split in M2: STIX tools with version and coverage, the triage table, the human-in-the-loop step, and the comparison experiments.

## How to run

From the `Project/` folder, with `GROQ_API_KEY` in `.env`:

```powershell
chainlit run app/agent/analyst_app.py              # analyst workflow
python experiments/run_evaluation.py --limit 2     # short trial of the evaluation
pip install pytest; pytest tests -q                # tests, no API key needed
```

## What was added

| File | Purpose |
| :--- | :--- |
| `mitre/attack_tools.py` | The three STIX tools for the full dataset: ranked search, revoked IDs with their replacement, version and coverage |
| `data/enterprise-attack.json`, `scripts/build_stix_dataset.py` | Enterprise ATT&CK v20.1 and the script that rebuilds it |
| `mitre/report_validator.py` | Checks every table row and removes mappings that fail |
| `app/agent/analyst_app.py` | Triage table, evidence comparison and analyst review on top of `app.py` |
| `data/evaluation/cases.jsonl` | 28 draft test cases |
| `experiments/run_evaluation.py`, `experiments/metrics.py` | Evaluation with one saved folder per run |
| `tests/` | Automated tests |

## Instructor comments and where they are handled

**After M1**

| Comment | Handled by |
| :--- | :--- |
| Separate "the ID exists" from "the mapping is correct" | The validator checks existence. The report then shows each quote next to the official ATT&CK description, so the analyst can judge the match. The metrics report *Valid IDs* and *Unsupported mappings* separately. |
| Evidence and justification for every mapping | A row without a verbatim quote or without a justification is removed. |
| Define ground truth, precision, recall and F1 in advance | See *Evaluation method* below. |
| Missing information, contradicting evidence, misleading instructions | Test cases in the categories `no_technique`, `ambiguous` and `adversarial`. |
| The analyst can verify, challenge, correct or reject, with documented reasons | Approve, Correct, Reject and Challenge buttons. A written reason is mandatory. A challenge goes back to the agent, and its answer is validated again. Everything is saved in `experiments/analyst_decisions.jsonl`. |
| Document the STIX version and coverage limits | See *STIX dataset* below. The version is also shown when the app starts. |

**After M3, for M4**

| Comment | Handled by |
| :--- | :--- |
| Automatic and mandatory validation before the final answer | In `full_agent`, a report with problems goes back to the model once. Mappings that still fail are removed and listed with the reason. The other two modes are checked but shown unfiltered, because the comparison has to show what the model wrote. |
| Larger STIX dataset and more test cases | 706 techniques. 28 draft cases in addition to the existing 8. |
| Quantitative comparison of the three modes | The comparison with real results is Shir's (`run_eval.py`, `analysis.md`). `run_evaluation.py` adds measurements before and after filtering, parent-technique matching, confidence intervals and outdated IDs. **It has not been run with the real model yet.** |
| Reproducible results in `experiments` | Each run folder holds the configuration, file hashes, cases and raw outputs. `--report` recomputes the metrics without API calls. |

## STIX dataset: version and coverage

- Official MITRE release Enterprise ATT&CK **v20.1**, STIX 2.1, with all **706 active** techniques and sub-techniques. The build script checks the SHA-256 of the download.
- 161 revoked or deprecated techniques are listed without a description. Example: `T1562.001` was replaced by `T1685`. An outdated ID is therefore not confused with an invented one.
- Recent releases split the tactic *Defense Evasion* into *Stealth* and *Defense Impairment*.
- Mobile and ICS are not included. The search is lexical, so unusual wording can miss a technique.
- `app.py` still uses the 10-technique subset, which is based on v16.1.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. See `data/ATTACK-LICENSE.txt`.

## Evaluation method

**Ground truth.** Each case has `expected` techniques. `also_accept` lists a broader answer that is also correct, and `optional` lists defensible extras that are not scored. The 28 texts and their labels were **drafted with AI help and are not ground truth until both of us have reviewed them**, before the evaluation is run.

**What counts as reported.** Only techniques that the report presents as mapped, using the rule from Shir's `validator.py`. IDs that the report rejects are not counted.

| Metric | Definition |
| :--- | :--- |
| Precision | Correct reported techniques / all scored reported techniques |
| Recall | Expected techniques that were found / all expected techniques |
| F1 | 2 · Precision · Recall / (Precision + Recall), pooled over all cases. *Mean F1 per case* uses the definition of `run_eval.py`. |
| Parent-technique F1 | The same after reducing `T1110.001` to `T1110` |
| Valid IDs | Reported IDs that exist in the current ATT&CK version |
| Invented / outdated IDs | IDs that never existed / were revoked or deprecated |
| Unsupported mappings | Reported techniques that are wrong for the text, even if the ID is valid |
| Response time | Seconds per report, without waiting for rate limits |

**Check against real outputs.** The metrics were applied to the model outputs already saved in `experiments/`. The mean F1 per case is the same as in `analysis.md`: 0.347 / 0.792 / 0.975 for run `20261224T124611Z` and 0.405 / 0.792 / 0.950 for run `20261227T100001Z`. The new validator confirmed the same techniques in all 16 `full_agent` outputs. These outputs have no triage table yet, so the new output format still has to be tried with the real model.

## Still to do (Orian)

**Before submitting M4**

1. Review the 28 cases together with Shir and correct the labels.
2. Run `run_evaluation.py --limit 2` with the real model, and check that the triage table is parsed correctly.
3. Run the full evaluation. By the request count in `analysis.md`, 28 cases need about 150 requests, so with a limit of 100 per day this takes two days (`--resume` continues a stopped run).
4. Try Approve, Correct, Reject and Challenge on real reports.
5. Write down the findings, including where the full dataset makes the agent worse. With 706 techniques there are more ways to choose a wrong one.

**Later improvements**

- Collect the 4-5 excerpts from public CTI reports planned in M2 (300-1,000 words). Two should have an official ATT&CK table, and two should be mapped by both of us before running.
- Use the analyst decisions as data, for example how often a mapping was corrected and why.
- Merge `attack_tools.py` with `mitre_tools.py`, and the two evaluation scripts, once we agree on one version.

## Decisions for both of us

- Which dataset is the default, 10 techniques or the full one? The existing results were measured on 10, so a change needs a new run.
- Is `analyst_app.py` the main app for the submission, or should its parts move into `app.py`?
- Should the README link to this document?
