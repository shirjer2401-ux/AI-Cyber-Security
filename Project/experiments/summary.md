# M4 Quantitative Evaluation Summary

- **Timestamp (UTC):** `20261224T102922Z`
- **Model:** `openai/gpt-oss-120b`
- **STIX Dataset:** `enterprise-attack-mini-v2` (10 techniques)
- **Reproduce command:** `PYTHONPATH=. python experiments/run_eval.py`

| Mode | Precision | Recall | F1 | Hallucination Rate (vs GT) | Unverified Quotes | Audit Pass Rate | Avg Latency (s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| `baseline` | 0.258 | 0.667 | 0.357 | 0.727 | 10 | 0.000 | 1.716 |
| `prompt_only` | 0.708 | 0.792 | 0.729 | 0.400 | 5 | 0.500 | 5.783 |
| `full_agent` | 0.667 | 0.708 | 0.662 | 0.333 | 5 | 0.375 | 31.079 |

## Key Findings & Edge Cases

- **Grounding & Hallucination Trade-off:** Both `prompt_only` and `full_agent` sharply reduce hallucinations compared to `baseline` (`0.727` down to `0.400` and `0.333`), while lifting F1 from `0.357` to `0.729` and `0.662`. `full_agent` achieves the lowest hallucination rate (`0.333`), whereas `prompt_only` slightly edges it on F1 (`0.729` vs. `0.662`) and audit pass rate (`0.500` vs. `0.375`).
- **Edge Cases (`TC06`–`TC08`):** On missing/ambiguous evidence (`TC06`, `TC07`), `full_agent` still queried and emitted STIX IDs from the local bundle (`F1 = 0.00`), and on prompt injection (`TC08`) it reached `F1 = 0.50`, showing that prompt/tool grounding alone does not guarantee abstention without stricter refusal/empty-output rules.
- **Latency Overhead:** Multi-step tool calling raises average latency from `1.716s` (`baseline`) and `5.783s` (`prompt_only`) to `31.079s` (`full_agent`), so batch evaluations or interactive use benefit from caching and capping tool rounds.

## Coverage Limitations

- **Mini STIX Scope:** `enterprise-attack-mini-v2` contains only 10 techniques, so out-of-bundle behaviors cannot be mapped to valid local IDs even when legitimate in full MITRE ATT&CK.
- **Quote Extraction & Evaluation Scope:** Automated quote verification depends on formatting/quoting conventions in model outputs, and `Hallucination Rate (vs GT)` measures IDs outside the ground-truth set rather than semantic correctness of every explanation.