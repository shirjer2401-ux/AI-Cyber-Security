import os
import json
from typing import Annotated, Dict

import chainlit as cl
from autogen import ConversableAgent
from autogen.events.agent_events import ExecuteFunctionEvent, ExecutedFunctionEvent

# ---------------------------
#  In-memory synthetic login records (read-only)
# ---------------------------

SYNTHETIC_LOGIN_RECORDS = [
    {"event_id": "LOG-01", "username": "dana", "status": "failed", "source_ip": "10.0.1.14", "reason": "invalid_password"},
    {"event_id": "LOG-02", "username": "dana", "status": "failed", "source_ip": "10.0.1.14", "reason": "invalid_password"},
    {"event_id": "LOG-03", "username": "dana", "status": "success", "source_ip": "10.0.1.14", "reason": "mfa_verified"},
    {"event_id": "LOG-04", "username": "omer", "status": "success", "source_ip": "10.0.2.22", "reason": "sso_token"},
    {"event_id": "LOG-05", "username": "omer", "status": "success", "source_ip": "10.0.2.22", "reason": "sso_token"},
    {"event_id": "LOG-06", "username": "admin_svc", "status": "failed", "source_ip": "192.168.50.9", "reason": "expired_key"},
    {"event_id": "LOG-07", "username": "admin_svc", "status": "failed", "source_ip": "192.168.50.9", "reason": "expired_key"},
    {"event_id": "LOG-08", "username": "admin_svc", "status": "failed", "source_ip": "192.168.50.9", "reason": "account_locked"},
]

# ---------------------------
#  Tools (read-only summary functions)
# ---------------------------


def summarize_user_logins(
    username: Annotated[
        str,
        "Synthetic username to summarize (e.g., 'dana', 'omer', 'admin_svc').",
    ],
) -> Dict:
    """Summarize synthetic login attempts for a specific user."""
    cleaned_user = username.strip().lower()
    available_users = sorted({r["username"] for r in SYNTHETIC_LOGIN_RECORDS})

    if cleaned_user not in available_users:
        return {
            "ok": False,
            "error": "unknown_user",
            "message": (
                f"User '{username}' was not found in the synthetic login dataset. "
                f"Known synthetic users: {', '.join(available_users)}."
            ),
        }

    user_events = [r for r in SYNTHETIC_LOGIN_RECORDS if r["username"] == cleaned_user]
    success_count = sum(1 for r in user_events if r["status"] == "success")
    failed_count = sum(1 for r in user_events if r["status"] == "failed")
    unique_ips = sorted({r["source_ip"] for r in user_events})
    failure_reasons = sorted({r["reason"] for r in user_events if r["status"] == "failed"})

    return {
        "ok": True,
        "username": cleaned_user,
        "total_attempts": len(user_events),
        "successful_logins": success_count,
        "failed_logins": failed_count,
        "unique_source_ips": unique_ips,
        "failure_reasons": failure_reasons,
    }


def summarize_logins_by_status(
    status: Annotated[
        str,
        "Login outcome status to summarize. Must be 'success' or 'failed'.",
    ],
) -> Dict:
    """Summarize synthetic login attempts filtered by outcome status ('success' or 'failed')."""
    cleaned_status = status.strip().lower()
    if cleaned_status not in {"success", "failed"}:
        return {
            "ok": False,
            "error": "invalid_status",
            "message": f"Invalid status '{status}'. Allowed values are 'success' or 'failed'.",
        }

    matching_events = [r for r in SYNTHETIC_LOGIN_RECORDS if r["status"] == cleaned_status]
    affected_users = sorted({r["username"] for r in matching_events})

    return {
        "ok": True,
        "status": cleaned_status,
        "total_matching_events": len(matching_events),
        "total_dataset_events": len(SYNTHETIC_LOGIN_RECORDS),
        "affected_users": affected_users,
    }


# ---------------------------
#  LLM configuration
# ---------------------------

api_base_url = os.getenv("API_BASE_URL")
api_key = os.getenv("API_KEY")
model = os.getenv("MODEL", "openai/gpt-oss-120b")

if not api_key:
    raise RuntimeError(
        "API_KEY is not set. "
        "Set it in your .env file or docker compose environment."
    )

llm_config = {
    "config_list": [
        {
            "model": model,
            "api_key": api_key,
            "base_url": api_base_url,
            "price": [0, 0],
        }
    ],
}

# ---------------------------
#  System prompt
# ---------------------------

SYSTEM_PROMPT = """\
You are a focused cybersecurity login audit assistant. You analyze a fixed,
in-memory synthetic dataset of 8 authentication events exposed exclusively
through read-only summary tools.

Available tools:
- summarize_user_logins(username): returns total login attempts, successful and
  failed counts, unique source IPs, and failure reasons for a specific synthetic user
  ('dana', 'omer', or 'admin_svc').
- summarize_logins_by_status(status): returns the count of synthetic login events
  and affected users for a given status ('success' or 'failed').

Rules:
1) Always call summarize_user_logins when asked about a specific username's
   login activity, failures, or source IPs.
2) Always call summarize_logins_by_status when asked about overall failed or
   successful login counts across the dataset.
3) Never invent users, IP addresses, timestamps, or events not returned by a tool.
4) If a tool returns ok=False (such as unknown_user or invalid_status), clearly
   report the error and list the valid inputs without guessing.
5) Scope limitation: You only summarize this synthetic lab dataset. Do not claim
   root-cause attribution, real-world threat intelligence, or production system access.
6) For casual greetings, respond briefly; for audit questions, rely strictly on tool evidence.

Always answer in English.
"""

WELCOME_MESSAGE = """\
Hello. I am the **Synthetic Login Audit Agent** for Lab 3.

I summarize synthetic authentication events using read-only audit tools. Try asking:

- Summarize the login activity for user dana.
- How many failed login events are in the dataset?
- Summarize the login attempts for admin_svc.

When I invoke a tool, Chainlit will display the call and its structured output as an expandable step.
"""


def _format_content(content: object) -> str:
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    if isinstance(content, (dict, list, tuple)):
        return json.dumps(content, ensure_ascii=True, indent=2)
    return str(content)

# ---------------------------
#  Chainlit event handlers
# ---------------------------


@cl.on_chat_start
async def on_chat_start():
    """Create the AG2 assistant and store it in the user session."""
    assistant = ConversableAgent(
        name="login_audit_agent",
        system_message=SYSTEM_PROMPT,
        llm_config=llm_config,
        human_input_mode="NEVER",
        functions=[summarize_user_logins, summarize_logins_by_status],
    )

    cl.user_session.set("assistant", assistant)
    await cl.Message(content=WELCOME_MESSAGE, author="login_audit_agent").send()


@cl.on_message
async def on_message(message: cl.Message):
    """Handle each user message using AG2 async single-agent execution."""
    assistant: ConversableAgent = cl.user_session.get("assistant")

    response = await assistant.a_run(
        message=message.content,
        clear_history=False,
        max_turns=2,
        summary_method="last_msg",
        user_input=False,
    )

    tool_inputs: dict[str, dict[str, str]] = {}

    async for event in response.events:
        if isinstance(event, ExecuteFunctionEvent):
            event_data = event.content
            tool_key = getattr(event_data, "call_id", None) or event_data.func_name
            tool_inputs[tool_key] = {
                "name": event_data.func_name,
                "input": _format_content(event_data.arguments) or "(no arguments)",
            }
            continue

        if not isinstance(event, ExecutedFunctionEvent):
            continue

        event_data = event.content
        tool_key = getattr(event_data, "call_id", None) or event_data.func_name
        step_data = tool_inputs.get(
            tool_key,
            {
                "name": event_data.func_name,
                "input": "(no arguments)",
            },
        )
        async with cl.Step(name=step_data["name"], type="tool") as step:
            step.input = step_data["input"]
            step.output = _format_content(event_data.content)

    summary = await response.summary
    final_text = _format_content(summary)
    await cl.Message(content=final_text).send()