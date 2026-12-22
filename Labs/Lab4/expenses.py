MONTHLY_BUDGET = 2500.0

EXPENSES = {
    "Food": 850.0,
    "Transport": 320.0,
    "Education": 600.0,
    "Entertainment": 280.0,
}


def get_category_spending(category: str) -> float | None:
    """Return monthly spending for a supported category, or None if not tracked."""
    normalized = category.strip().title()
    return EXPENSES.get(normalized)


def get_budget_summary() -> dict:
    """Return a read-only summary of the monthly budget and tracked categories."""
    total_spent = sum(EXPENSES.values())
    return {
        "monthly_budget": MONTHLY_BUDGET,
        "total_spent": total_spent,
        "remaining": MONTHLY_BUDGET - total_spent,
        "categories": sorted(EXPENSES.keys()),
    }