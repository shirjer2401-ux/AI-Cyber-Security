# CTI-to-MITRE ATT&CK Mapping Agent (M3 Prototype)

A grounded CTI-to-MITRE ATT&CK mapping prototype built with **Chainlit** and **Groq API** (`openai/gpt-oss-120b`). The agent extracts concrete adversary behaviors from raw CTI snippets, verifies candidate techniques against a local STIX dataset using tool calling, attaches exact verbatim quotes, and avoids hallucinating techniques that are absent from the local dataset.

## Project Structure

```text
Project/
├── app/
│   └── agent/
│       └── app.py                     # Chainlit UI + Groq tool-calling agent loop
├── data/
│   └── enterprise-attack-mini.json    # Minimal local STIX dataset (T1110, T1046)
├── mitre/
│   └── mitre_tools.py                 # Local STIX search, validation, and quote tools
├── tests/                             # pytest tests for the tools and the agent loop
├── experiments/                       # analyst_decisions.jsonl is written here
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

## Evidence Check

Every quote in the report is verified programmatically against the pasted CTI text (`check_report_quotes`). Quotes that are not found verbatim are listed in a warning under the report, so the analyst does not have to trust the model's citation.

## STIX Dataset: Version and Coverage Limits

- File: `data/enterprise-attack-mini.json` (STIX 2.1 bundle `bundle--lab1a-mitre-attack-mini`, objects last modified 2026-07-11). The same details are printed when the app starts and by `python mitre/mitre_tools.py` (`get_stix_metadata`).
- It is a reduced dataset with **only 2 techniques: T1110 (Brute Force) and T1046 (Network Service Discovery)**. It has no sub-techniques.
- A real ATT&CK technique that is missing here (for example `T1059.001`) is reported as **"not in local dataset"**, not as an invalid or invented ID. When only a sub-technique is missing, `validate_technique_id` still returns `valid = false` but also names the parent technique if it exists locally (for example `T1110.001` -> parent `T1110`).
- Because of this, recall is limited by the dataset, not only by the model, and "invalid ID" in the baseline comparison must be read as "not in the local file". The evaluation should separate IDs that do not exist in real ATT&CK from IDs that exist in ATT&CK but not in the mini file.
- The keyword search splits queries into words, ranks results and uses a small alias list (for example "port scan" -> service discovery). It only searches the local file, so a behavior with no matching technique returns an empty list.

## Running the Tests

```powershell
pip install pytest
pytest tests -q
```

The tests cover `mitre_tools.py` and the agent loop (with a fake Groq client, so no API key is needed).

---

## Sample Inputs and Outputs (M3 Verification)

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
