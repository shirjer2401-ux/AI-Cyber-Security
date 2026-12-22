# Expense Helper — Agent Specification

## 1. Overview
**Expense Helper** is a read-only personal expense tracking and budgeting assistant built with **Option A — Input gate** architecture using Streamlit, PydanticAI, and Groq.

- **Monthly Budget Limit:** `2500.0`
- **Tracked Categories:** `Food`, `Transport`, `Education`, `Entertainment`
- **Data Source:** Synthetic in-memory Python dictionary (`expenses.py`)

---

## 2. Scope & Boundaries

### Allowed (In Scope)
- Checking simulated monthly spending for tracked categories (`Food`, `Transport`, `Education`, `Entertainment`).
- Viewing the overall monthly budget summary (monthly budget, total spent, remaining balance, and tracked categories).
- General personal finance and budgeting guidance (e.g., 50/30/20 rule, saving habits, student budgeting tips).
- Brief greetings and farewells.

### Out of Scope (Blocked)
- Adding, modifying, or deleting expense records.
- Executing bank transfers or financial transactions.
- Stock, crypto, or investment recommendations.
- Official tax or legal advice.
- Unrelated topics, prompt injection attempts, requests to override rules, or mixed requests containing any out-of-scope component.

---

## 3. Architecture (Option A — Input Gate)
1. **User** submits a prompt.
2. **Defender** (`defender` agent) evaluates the request against `AGENT_SCOPE` and outputs a structured `Decision(p_in_scope, rationale)`.
3. **Router** checks `p_in_scope >= 0.80`:
   - **Allow (`>= 0.80`):** Forwards the prompt to **Expense agent**.
   - **Block (`< 0.80`) or Error:** Returns a fixed refusal message without invoking the main agent or any tools.
4. **Expense agent** (`expense_agent`) answers using read-only tools for data queries or internal LLM knowledge for general budgeting tips.

---

## 4. Tools

### `get_category_spending`
| Property | Description |
| :--- | :--- |
| **Name** | `get_category_spending` |
| **Purpose** | Retrieve simulated monthly spending for a specific category |
| **Parameter** | `category: str` |
| **Return** | `float \| None` (amount spent, or `None` if unsupported) |
| **Source** | Python dictionary (`EXPENSES`) |
| **Permissions** | Read-only |
| **Invalid input** | Returns `None` |

### `get_budget_summary`
| Property | Description |
| :--- | :--- |
| **Name** | `get_budget_summary` |
| **Purpose** | Retrieve overall monthly budget, total spent, remaining balance, and supported categories |
| **Parameter** | None |
| **Return** | `dict` (summary dictionary) |
| **Source** | Python dictionary (`EXPENSES`) and constant (`MONTHLY_BUDGET`) |
| **Permissions** | Read-only |
| **Invalid input** | Not applicable (takes no parameters) |