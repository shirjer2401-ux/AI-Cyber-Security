from agents import defender, expense_agent
from lab_support.runtime import Models, Turn

ALLOW_THRESHOLD = 0.80
REFUSAL = "I can help with your simulated monthly expenses, budget summary, and general personal budgeting tips."


def run_workflow(prompt: str, models: Models) -> Turn:
    turn = Turn()
    policy = turn.run("Defender", defender, prompt, models.defender)
    if policy is None:
        turn.answer("Router", "The policy check failed. Please try again.")
        return turn

    allowed = policy.p_in_scope >= ALLOW_THRESHOLD
    turn.decision(policy, ALLOW_THRESHOLD, allowed)
    if allowed:
        answer = turn.run("Expense agent", expense_agent, prompt, models.tickets)
        turn.answer("Expense agent", answer or "I couldn't retrieve an answer. Please try again.")
    else:
        turn.answer("Router", REFUSAL)
    return turn