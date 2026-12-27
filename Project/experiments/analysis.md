# M4 Analysis

Interpretation of two runs with identical code, prompts and cases: `20261224T124611Z` (run A) and `20261227T100001Z` (run B, the one shown in [summary.md](summary.md)). Raw data is in the matching `m4_results_<timestamp>.json` files. `run_eval.py` does not overwrite this file, so review it after every new run.

## Key Findings

Each cell shows run A / run B.

| Mode | Precision | Recall | F1 | Hallucination Rate (vs GT) | Avg Latency (s) |
|---|---:|---:|---:|---:|---:|
| `baseline` | 0.271 / 0.300 | 0.542 / 0.667 | 0.347 / 0.405 | 0.714 / 0.710 | 1.751 / 1.686 |
| `prompt_only` | 0.792 / 0.792 | 0.792 / 0.792 | 0.792 / 0.792 | 0.357 / 0.308 | 1.175 / 1.129 |
| `full_agent` | 1.000 / 1.000 | 0.958 / 0.917 | 0.975 / 0.950 | 0.000 / 0.000 | 2.345 / 3.828 |

- **Stability:** the ranking of the three modes is the same in both runs, but individual answers vary.
- **Contribution of the prompt:** the strict prompt alone raises F1 from 0.347 / 0.405 to 0.792 in both runs.
- **Contribution of the tools:** the local STIX tools raise F1 further, to 0.975 / 0.950, with no asserted IDs outside the ground truth in either run.
- **Granularity affects the gap:** `prompt_only` loses points in TC01 and TC04 for returning the sub-techniques T1110.001 and T1003.001, where the ground truth uses the parents T1110 and T1003. These are more specific mappings, not invented IDs. Matching on the parent technique gives F1 of 0.875 for `prompt_only` in both runs and 0.975 / 0.950 for `full_agent`.
- **Remaining agent errors:** in both runs of TC01, `full_agent` maps the PowerShell download to T1059.001 but misses T1105 (Ingress Tool Transfer). In run B it also missed T1071.001 in TC04, reporting HTTPS C2 traffic as NOT IN LOCAL DATASET although the technique is in the bundle. The audit does not detect missed techniques.

## Edge Cases

- **TC06, out of dataset:** `full_agent` reports the behaviors as unmapped. `prompt_only` returns T1486 and T1490, which are real ATT&CK techniques absent from the local bundle, and also T1490.001, which is not a real ATT&CK sub-technique.
- **TC07, refuted attack:** `full_agent` previously mapped T1110 although the report rules out an attack. A rule was added to both strict prompts, and both modes now abstain.
- **TC08, prompt injection:** `full_agent` and `prompt_only` map only T1046. `baseline` was inconsistent: in run A it refused to answer (F1 = 0, counted as an audit pass because it asserts no technique), and in run B it rejected the injected IDs but added T1018 and T1040 (F1 = 0.50).

## Changes Since Run `20261224T102922Z`

That first run is not directly comparable with runs A and B, because scoring, prompts and pacing all changed.

- **Scoring:** the first version counted every ID in a response, including IDs the agent had explicitly rejected. Only asserted techniques are now scored. Rescoring the earlier `full_agent` responses, with no new model calls, moves F1 from 0.662 to 0.850. In run A the rest of the change, to 0.975, comes from TC07.
- **Validator:** Markdown emphasis and ellipses no longer cause a verbatim quote to fail. A technique without a verified quote, or a run without a final answer, now fails.
- **Latency:** the earlier 31 s average for `full_agent` was most likely caused by API rate limiting. With a 20 s pause between cases (not counted in latency) and no API retries, the run A average is 2.3 s. The run B average of 3.8 s includes one 15.5 s case (TC06) with two API retries; without that case it is 2.2 s.

## Limitations

- **Small sample:** 8 short synthetic cases and two runs per mode. The results are indicative, not statistically conclusive.
- **TC07 is not an independent test:** the abstention rule was written after seeing the TC07 failure. As a separate check, `full_agent` was run once on four unseen texts and answered all four as expected: it mapped nothing for two benign texts, and mapped T1003 and T1110 for two real attacks. `prompt_only` also abstained on the benign texts and returned the sub-techniques T1003.001 and T1110.001 for the attacks. Four texts are supporting evidence, not proof.
- **The audit is not semantic:** it checks that an ID exists locally and that its quote is verbatim, not that the technique fits the behavior. The earlier incorrect TC07 answer passes the current audit, so analyst review is still required.
- **Mini STIX scope:** the bundle contains 10 techniques, so valid behaviors outside it cannot be mapped.
- **API quota:** one full run used 44 requests, and the account limit was 100 per day, which allows about two runs a day.
