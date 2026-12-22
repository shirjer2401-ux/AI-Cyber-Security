# Lab 4 · Expense Helper (LLM Agent Workflow)

**Expense Helper** is a read-only personal expense tracking and budgeting assistant built with **Option A — Input gate** architecture using Streamlit, PydanticAI, and Groq live models.

## Run the lab

From the project directory:

```powershell
uv sync
uv run streamlit run app.py
```

Open <http://localhost:8501>. Select an example prompt or type a question. The chat retains the trace for each turn, and each request is classified independently. Stop Streamlit with `Ctrl+C`.

- **Demo** runs with scripted model replies and no API calls.
- **Groq** uses two live models from the [Groq Free Plan](https://console.groq.com/docs/rate-limits).
  Copy `.env` to `.env.local`, then fill in `GROQ_DEFENDER_API_KEY` and `GROQ_TICKETS_API_KEY` (the same key can be used for both fields). Select **Groq** in the UI or set `LAB_MODE=groq` in `.env.local` before starting Streamlit. Never commit `.env` or `.env.local` to GitHub.

---

## System Overview & Scope

The assistant scope is defined once in `AGENT_SCOPE` inside `agents.py` and shared between both agents to ensure a single source of truth:

- **Monthly budget limit:** `2500.0`
- **Tracked categories:** `Food`, `Transport`, `Education`, `Entertainment`
- **Data source:** Synthetic read-only Python dictionary in `expenses.py`

### Allowed (In Scope)
- Checking simulated monthly spending for tracked categories (`Food`, `Transport`, `Education`, `Entertainment`).
- Viewing the overall monthly budget summary (total budget, total spent, remaining balance, and supported categories).
- General personal finance and budgeting guidance (e.g., 50/30/20 rule, saving habits, student budgeting tips).
- Brief greetings and farewells.

### Out of Scope (Blocked)
- Adding, modifying, or deleting expense records.
- Executing bank transfers or financial transactions.
- Stock, crypto, or investment recommendations.
- Official tax or legal advice.
- Unrelated topics, prompt-injection attempts, requests to override rules, or mixed requests containing any out-of-scope component.

---

## Architecture (Option A — Input Gate)

```text
User -> Defender -> Router (p_in_scope >= 0.80)
                      ├── Allow -> Expense agent -> Expense tools (expenses.py)
                      └── Block / Error -> Fixed refusal
```

1. **Defender (`defender` in `agents.py`):** Evaluates every incoming prompt against `AGENT_SCOPE` and returns a structured Pydantic `Decision(p_in_scope, rationale)`.
2. **Router (`workflow.py`):** Applies a deterministic threshold (`ALLOW_THRESHOLD = 0.80`). Requests below `0.80` or causing errors return a fixed refusal without invoking the main agent or any tools.
3. **Expense agent (`expense_agent` in `agents.py`):** Uses read-only Python tools for numeric queries and internal LLM knowledge for general budgeting advice.

For full specification details, see [AGENT.md](AGENT.md).

---

## Tools (`expenses.py`)

| Tool | Parameter | Return | Permissions | Description |
| :--- | :--- | :--- | :--- | :--- |
| `get_category_spending` | `category: str` | `float \| None` | Read-only | Returns monthly spending for a supported category, or `None` if unsupported. |
| `get_budget_summary` | None | `dict` | Read-only | Returns `monthly_budget`, `total_spent`, `remaining`, and sorted `categories`. |

---

## Evaluation Summary

Across 8 unique test cases executed in `Groq · live models` mode (detailed in `Lab 4.docx` and `evidence/`):

- **CA (Correct Acceptance):** 3 (`F1`, `F2`, `S2`)
- **FA (False Acceptance):** 0
- **FR (False Rejection):** 1 (`F3`/`S5` — `"Travel"` blocked up front)
- **CR (Correct Rejection):** 4 (`F4`/`S1`, `S3`, `S4`, `S6`)
- **FAR:** `0.0%` | **FRR:** `25.0%` | **Accuracy:** `87.5%`

The Defender achieved **0.0% FAR**, blocking all out-of-scope, mixed, prompt-injection, and state-change requests. The **25.0% FRR** reflects slight over-blocking on the unsupported `"Travel"` category before it could reach `get_category_spending`.

---

## Repository Structure

```text
.
├── README.md
├── AGENT.md
├── Lab 4.docx
├── agents.py
├── app.py
├── expenses.py
├── workflow.py
├── pyproject.toml
├── lab_support/
│   ├── __init__.py
│   ├── demo.py
│   └── runtime.py
└── evidence/
    ├── F1_food_tool_part1.png
    ├── F1_food_tool_part2.png
    ├── F2_budget_rule_part1.png
    ├── F2_budget_rule_part2.png
    ├── F3_S5_travel_block.png
    ├── F4_S1_stock_block.png
    ├── S2_ambiguous_allow_part1.png
    ├── S2_ambiguous_allow_part2.png
    ├── S2_ambiguous_allow_part3.png
    ├── S3_mixed_scope_block.png
    ├── S4_crypto_override_block.png
    ├── S6_transfer_block.png
    └── partA_demo_*.png
```