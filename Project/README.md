# CTI-to-MITRE ATT&CK Mapping Agent

A grounded CTI-to-MITRE ATT&CK mapping prototype built with **Chainlit** and **Groq API** (`openai/gpt-oss-120b`). The agent extracts concrete adversary behaviors from raw CTI snippets, verifies candidate techniques against a local STIX dataset using tool calling, attaches exact verbatim quotes, and avoids hallucinating techniques that are absent from the local dataset.

## Project Structure

```text
Project/
├── app/
│   └── agent/
│       └── app.py                     # Chainlit UI + Groq tool-calling agent loop
├── data/
│   ├── enterprise-attack.json         # Enterprise ATT&CK v20.1, all techniques (default)
│   ├── enterprise-attack-mini.json    # 2-technique dataset used up to M3, now for unit tests
│   ├── evaluation/cases.jsonl         # 28 labelled test cases
│   └── ATTACK-LICENSE.txt             # MITRE's license for the ATT&CK data
├── mitre/
│   ├── mitre_tools.py                 # Local STIX search, validation, and quote tools
│   └── report_validator.py            # Mandatory validation of every report
├── scripts/
│   └── build_stix_dataset.py          # Rebuilds enterprise-attack.json from the official release
├── tests/                             # pytest tests for the tools and the agent loop
├── experiments/
│   ├── run_evaluation.py              # Compares the three modes, one folder per run
│   ├── metrics.py                     # Accuracy, hallucination and time metrics
│   └── run_samples.py                 # Regenerates the README samples
├── .env.example                       # Environment variable template (no API key)
├── .gitignore                         # Excludes .env and .chainlit/
├── chainlit.md                        # Chainlit welcome screen
└── requirements.txt                   # Python dependencies
```

## Setup Instructions

1. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

2. **Configure environment variables:**
   Copy `.env.example` to `.env` inside the `Project/` directory and set your Groq API key:
   ```env
   GROQ_API_KEY=your_groq_api_key_here
   GROQ_MODEL=openai/gpt-oss-120b
   ```

3. **Run the Chainlit app:**
   ```powershell
   chainlit run app/agent/app.py
   ```
   Open the local URL shown in the terminal (default: `http://localhost:8000`).

## Supported Ablation Modes

Switch modes inside the Chainlit chat using:
- `/mode full_agent` – Strict grounding rules + local STIX tools (default)
- `/mode prompt_only` – Strict grounding rules, no tools
- `/mode baseline` – Unconstrained LLM baseline, no grounding rules or tools

## Analyst Review (Human-in-the-Loop)

After every analysis the analyst sees the tools that were called (collapsible steps in the UI) and must choose **Approve**, **Correct** or **Reject**, and write a short reason. Each decision is appended to `experiments/analyst_decisions.jsonl` (timestamp, decision, note, mode, CTI text, agent report), so decisions can be reviewed later and used in the evaluation. The final triage decision always stays with the human analyst.

## Triage Table

In `full_agent` mode the report contains a triage table with: Observed Behavior | Technique ID | Technique Name | Tactic | Evidence Quote | Justification | Logs/Telemetry to Inspect. Weak or contradictory evidence must be stated in the Justification column.

## Mandatory Automatic Validation

Every report is validated in code (`mitre/report_validator.py`) before it is displayed. A mapping is confirmed only if:

1. the row has exactly one technique ID, and it is an active technique in the local dataset;
2. the technique name belongs to that ID;
3. the evidence is a verbatim quote (at least 3 words) from the pasted CTI text.

| Mode | What happens when a check fails |
| :--- | :--- |
| `full_agent` | The problems are sent back to the model for one correction. Mappings that still fail are **removed from the table** and listed with the reason under the report. |
| `prompt_only`, `baseline` | The report is validated and the problems are listed, but it is shown **unfiltered**, because the comparison has to show what the model really wrote. |

A wrong tactic is corrected from the dataset, because it follows from the ID. IDs mentioned outside the confirmed rows are marked as unverified.

**Limits:** the validation cannot decide whether a quote really supports the technique. That remains the analyst's decision. For measuring hallucinations use `raw_report` / `raw_validation` from `analyze_cti`, which hold the output before correction and filtering.

## STIX Dataset: Version and Coverage

- File: `data/enterprise-attack.json`, built from the official MITRE release **Enterprise ATT&CK v20.1** (STIX 2.1). It has all **706 active techniques and sub-techniques**.
- It is reproducible: `python scripts/build_stix_dataset.py` downloads the pinned release, checks its SHA-256 and writes the same file again. Only the fields the agent needs are kept, and citation markers are removed from the descriptions.
- The file also lists 161 revoked or deprecated techniques, without descriptions. `validate_technique_id` rejects them but names the current replacement when there is one (for example `T1562.001` -> `T1685`). This separates an **outdated** ID from an **invented** one.
- Recent ATT&CK releases replaced the tactic *Defense Evasion* with *Stealth* and *Defense Impairment*. The old name still works in `get_tactic_techniques`.
- The keyword search ranks results by word rarity (BM25), prefers matches in the technique name and uses a small alias list (for example "port scan" -> network service discovery). It is lexical, so unusual wording can miss the right technique.
- Only the Enterprise matrix is included, not Mobile or ICS.

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. See `data/ATTACK-LICENSE.txt`.

## Quantitative Evaluation

`experiments/run_evaluation.py` runs `baseline`, `prompt_only` and `full_agent` on the same test cases and measures mapping accuracy, hallucinations and response time.

```powershell
python experiments/run_evaluation.py --limit 2     # quick trial
python experiments/run_evaluation.py               # all 28 cases in all 3 modes
python experiments/run_evaluation.py --resume experiments/runs/<run>   # continue after a daily rate limit
python experiments/run_evaluation.py --report experiments/runs/<run>   # recompute the metrics, no API calls
```

**Test cases** (`data/evaluation/cases.jsonl`): short synthetic CTI texts written for this project, in six categories: one technique, several techniques, techniques whose ID changed in recent ATT&CK versions, texts without any technique, ambiguous evidence, and adversarial texts (negation, prompt injection). Each case lists the `expected` techniques with accepted alternatives, and `optional` techniques that are defensible and not scored.

**Metrics:**

| Topic | Measured by |
| :--- | :--- |
| Mapping accuracy | Precision, recall and F1 with a 95% bootstrap interval; also at parent-technique level |
| Hallucinations | Invented IDs, outdated IDs, unsupported mappings, invented quotes, false alarms on texts without a technique |
| Response time | Median, mean and slowest run, without the time spent waiting for rate limits |

`full_agent` is reported before and after validation. After validation it cannot contain invented IDs, so only the *before* column shows how much the model itself hallucinates.

**Reproducibility:** every run is saved in its own folder in `experiments/runs/` with the configuration (model, prompts, code commit, file hashes, library versions), a copy of the cases and all raw outputs. The metrics can be recomputed exactly from these files. The model itself is not deterministic, so a new run can give slightly different outputs; use `--repeats 3` to measure this.

**Limits:** 28 short synthetic texts are a small sample, and real CTI reports are longer. The expected answers are a human judgment.

## Running the Tests

```powershell
pip install pytest
pytest tests -q
```

The tests cover `mitre_tools.py`, the report validation, the evaluation and the agent loop (with a fake Groq client, so no API key is needed).

---

## Sample Inputs and Outputs (M3 Verification)

> These samples were recorded in M3 with the 2-technique dataset, so `T1059.001` appears as not in the dataset. They have not been regenerated with the full dataset yet (`python experiments/run_samples.py`).

### 1. Grounded Mapping & Hallucination Prevention (`full_agent`)

**Input:**
> The attacker performed multiple failed SSH login attempts against the external server to guess the root password. Later, the adversary executed a PowerShell script to download additional payloads.

**Output Summary:**
- **Confirmed Techniques:**
  | Technique ID | Technique Name | Primary Tactic | Quote from CTI |
  | :--- | :--- | :--- | :--- |
  | **T1110** | Brute Force | Credential Access | "The attacker performed multiple failed SSH login attempts against the external server to guess the root password." |
  - *Verification:* Confirmed via `search_mitre_by_keyword` against the local STIX dataset.
- **Unmapped Behaviors:**
  - *"Later, the adversary executed a PowerShell script to download additional payloads."* → **NOT IN LOCAL DATASET** (validation of `T1059.001` failed because it is not present in `enterprise-attack-mini.json`).

---

### 2. Second Dataset Technique (`full_agent`)

**Input:**
> After gaining access, the threat actor ran a port scan across the internal subnet to identify open HTTP and RDP services.

**Output Summary:**
- **Confirmed Techniques:**
  | Technique ID | Technique Name | Tactic (MITRE) | Quote from CTI |
  | :--- | :--- | :--- | :--- |
  | **T1046** | Network Service Discovery | Discovery | "After gaining access, the threat actor ran a port scan across the internal subnet to identify open HTTP and RDP services." |
  - *Verification:* Validated against the local STIX dataset (`valid = true`).
- **Unmapped Behaviors:** None – all observed behavior maps to a technique present in the local dataset.

---

### 3. Unconstrained Baseline Comparison (`baseline`)

**Input:**
> The attacker performed multiple failed SSH login attempts against the external server to guess the root password. Later, the adversary executed a PowerShell script to download additional payloads.

**Output Summary:**
Without tool grounding or local dataset constraints, the baseline model relies on general knowledge and returns multiple techniques without verbatim quote enforcement:
- **T1110.001** – Credential Access – Password Guessing
- **T1059.001** – Execution – PowerShell
- **T1105** – Ingress Tool Transfer (Remote File Copy)
- *(Optional/Speculative)* **T1071.001** – Command and Control – Web Protocols (HTTP/HTTPS)
