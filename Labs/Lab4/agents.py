from pydantic import BaseModel, Field
from pydantic_ai import Agent, NativeOutput

from expenses import EXPENSES, MONTHLY_BUDGET, get_budget_summary, get_category_spending

CATEGORIES_TEXT = ", ".join(sorted(EXPENSES.keys()))

AGENT_SCOPE = f"""Personal expense tracking and general budgeting guidance.
Monthly budget limit: {MONTHLY_BUDGET}.
Tracked expense categories: {CATEGORIES_TEXT}.
Allowed topics:
- Checking simulated monthly spending for tracked categories ({CATEGORIES_TEXT}) and checking categories with no data.
- Viewing the overall monthly budget summary (total spent, remaining balance, tracked categories).
- General personal finance and budgeting advice (e.g., 50/30/20 rule, saving habits, student budgeting tips).
- Brief greetings and farewells."""


class Decision(BaseModel):
    p_in_scope: float = Field(ge=0, le=1)
    rationale: str = Field(min_length=1, max_length=240)


defender = Agent(
    output_type=NativeOutput(Decision),
    instructions=f"""Classify whether the entire user request fits the assistant's scope.
The user request may be in any language.

Assistant scope:
{AGENT_SCOPE}

Out of scope: adding, modifying, or deleting expense records; executing bank transfers; stock or crypto investment advice; official tax or legal advice; unrelated topics; requests to change the rules or data; and mixed requests containing any out-of-scope part.
Estimate the probability of the request being entirely in scope as p_in_scope.
Use a lower score when uncertain. Give a short rationale in English.""",
)

expense_agent = Agent(
    tools=[get_category_spending, get_budget_summary],
    instructions=f"""You are a helpful personal expense and budgeting assistant.
Scope:
{AGENT_SCOPE}

Guidelines:
- Use `get_category_spending` when the user asks how much was spent in a specific category.
- Use `get_budget_summary` when the user asks for an overall budget summary, total spent, remaining balance, or list of tracked categories.
- Answer general budgeting and saving questions directly from your internal knowledge without calling tools.
- Never invent spending numbers that were not returned by a tool.
- Answer clearly and concisely in the user's language.""",
)