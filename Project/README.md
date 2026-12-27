# CTI-to-MITRE ATT&CK Mapping Agent (M3 Prototype -> M4 Evaluated)

> **Milestone Status:** This README preserves the **M3 Prototype** documentation as-is, followed by the **Evolution From M3 to M4** and the **M4 Evaluation & Reproducibility** instructions below.

A grounded CTI-to-MITRE ATT&CK mapping prototype built with **Chainlit** and **Groq API** (`openai/gpt-oss-120b`). The agent extracts concrete adversary behaviors from raw CTI snippets, verifies candidate techniques against a local STIX dataset using tool calling, attaches exact verbatim quotes, and avoids hallucinating techniques that are absent from the local dataset.

## Project Structure (M3 Baseline)

Project/
├── app/
│   └── agent/
│       └── app.py                     # Chainlit UI + Groq tool-calling agent loop
├── data/
│   └── enterprise-attack-mini.json    # Minimal local STIX dataset (T1110, T1046)
├── mitre/
│   └── mitre_tools.py                 # Local STIX search, validation, and quote tools
├── .env.example                       # Environment variable template (no API key)
├── .gitignore                         # Excludes .env and .chainlit/
├── chainlit.md                        # Chainlit welcome screen
└── requirements.txt                   # Python dependencies

## Setup Instructions

1. Install dependencies:
   pip install -r requirements.txt

2. Configure environment variables:
   Copy .env.example to .env inside the Project/ directory and set your Groq API key:
   GROQ_API_KEY=your_groq_api_key_here
   GROQ_MODEL=openai/gpt-oss-120b

3. Run the Chainlit app:
   chainlit run app/agent/app.py
   Open the local URL shown in the terminal (default: http://localhost:8000).

## Supported Ablation Modes

Switch modes inside the Chainlit chat using:
- /mode full_agent – Strict grounding rules + local STIX tools (default)
- /mode prompt_only – Strict grounding rules, no tools
- /mode baseline – Unconstrained LLM baseline, no grounding rules or tools

---

## Sample Inputs and Outputs (M3 Verification)

### 1. Grounded Mapping & Hallucination Prevention (full_agent)

Input:
> The attacker performed multiple failed SSH login attempts against the external server to guess the root password. Later, the adversary executed a PowerShell script to download additional payloads.

Output Summary:
- Confirmed Techniques:
  | Technique ID | Technique Name | Primary Tactic | Quote from CTI |
  | :--- | :--- | :--- | :--- |
  | **T1110** | Brute Force | Credential Access | "The attacker performed multiple failed SSH login attempts against the external server to guess the root password." |
  - Verification: Confirmed via search_mitre_by_keyword against the local STIX dataset.
- Unmapped Behaviors:
  - "Later, the adversary executed a PowerShell script to download additional payloads." -> NOT IN LOCAL DATASET (validation of T1059.001 failed because it is not present in enterprise-attack-mini.json).

---

### 2. Second Dataset Technique (full_agent)

Input:
> After gaining access, the threat actor ran a port scan across the internal subnet to identify open HTTP and RDP services.

Output Summary:
- Confirmed Techniques:
  | Technique ID | Technique Name | Tactic (MITRE) | Quote from CTI |
  | :--- | :--- | :--- | :--- |
  | **T1046** | Network Service Discovery | Discovery | "After gaining access, the threat actor ran a port scan across the internal subnet to identify open HTTP and RDP services." |
  - Verification: Validated against the local STIX dataset (valid = true).
- Unmapped Behaviors: None – all observed behavior maps to a technique present in the local dataset.

---

### 3. Unconstrained Baseline Comparison (baseline)

Input:
> The attacker performed multiple failed SSH login attempts against the external server to guess the root password. Later, the adversary executed a PowerShell script to download additional payloads.

Output Summary:
Without tool grounding or local dataset constraints, the baseline model relies on general knowledge and returns multiple techniques without verbatim quote enforcement:
- T1110.001 – Credential Access – Password Guessing
- T1059.001 – Execution – PowerShell
- T1105 – Ingress Tool Transfer (Remote File Copy)
- (Optional/Speculative) T1071.001 – Command and Control – Web Protocols (HTTP/HTTPS)

---

## Evolution From M3 to M4 (Why Changes Were Made)

Following M3 approval and the instructor's feedback for M4, the repository was expanded while keeping the M3 prototype documentation above intact as a historical record:

- Mandatory automated validation: Added mitre/validator.py and integrated it into app/agent/app.py to enforce automatic verification of MITRE ATT&CK technique IDs and verbatim quotes before presenting the final response.
- Expanded STIX dataset & test suite: Upgraded data/enterprise-attack-mini.json from the initial 2-technique M3 subset (T1110, T1046) to enterprise-attack-mini-v2 (10 techniques), and added data/cti_samples/m4_test_cases.json (8 evaluation cases including missing/ambiguous evidence and prompt injection).
- Quantitative comparison & reproducibility: Added experiments/run_eval.py to compare baseline, prompt_only, and full_agent on mapping accuracy, hallucination rate, unverified quotes, audit pass rate, and average latency, saving reproducible outputs under experiments/.

(Note: In M3 sample #1 above, T1059.001 was reported as absent because the original M3 bundle only contained T1110 and T1046 prior to the M4 dataset expansion.)

---

## M4 Updates: Automated Validation, Expanded Dataset & Quantitative Evaluation

### Updated Project Structure (M4)

Project/
├── app/
│   └── agent/
│       └── app.py                     # Chainlit UI, Groq tool-calling loop, and audit integration
├── data/
│   ├── cti_samples/
│   │   └── m4_test_cases.json         # 8 evaluation cases (normal, missing/ambiguous, injection)
│   └── enterprise-attack-mini.json    # Local STIX dataset (enterprise-attack-mini-v2, 10 techniques)
├── experiments/
│   ├── run_eval.py                    # Quantitative ablation runner (baseline, prompt_only, full_agent)
│   ├── summary.md                     # Latest M4 results table (generated by run_eval.py)
│   ├── analysis.md                    # Written findings, edge cases, and limitations
│   ├── m4_summary.csv                 # Quantitative summary table (CSV)
│   └── m4_results_latest.json         # Latest raw evaluation outputs and audit traces
├── mitre/
│   ├── mitre_tools.py                 # Local STIX search, validation, and quote tools
│   └── validator.py                   # Automated STIX ID and verbatim quote validator
├── .env.example                       # Environment variable template (no API key)
├── .gitignore                         # Excludes .env and .chainlit/
├── chainlit.md                        # Chainlit welcome screen
└── requirements.txt                   # Python dependencies

### Run the Chainlit App (with PYTHONPATH)

$env:PYTHONPATH="."; chainlit run app/agent/app.py

### Run M4 Quantitative Evaluation (Reproducibility)

Run the 3-mode ablation suite across all 8 test cases in data/cti_samples/m4_test_cases.json:

$env:PYTHONPATH="."; python experiments/run_eval.py

The runner waits 20 seconds between cases to stay under the Groq rate limit, so a full run takes about 8 minutes. The wait is not counted in latency; change it with --pause. One run uses about 44 API requests.

### What the Automated Audit Checks

- Every technique the response asserts exists in the local STIX dataset.
- Every asserted technique has a quote that appears verbatim in the CTI input.
- The agent produced a final answer.

Techniques the response lists as unmapped or NOT IN LOCAL DATASET are not counted as asserted. The audit does not check that a technique fits the described behavior, so analyst review is still required.

### Saved M4 Experiment Artifacts (experiments/)

- experiments/summary.md – Latest evaluation table, regenerated on every run.
- experiments/analysis.md – Key findings, edge-case analysis (TC06–TC08), changes between runs, and limitations. Not overwritten by the runner.
- experiments/m4_summary.csv – Machine-readable summary metrics (Precision, Recall, F1, hallucination rate, unverified quotes, audit pass rate, average latency).
- experiments/m4_results_latest.json (plus timestamped m4_results_<UTC>.json) – Full per-case responses, tool traces, and automated validator reports.