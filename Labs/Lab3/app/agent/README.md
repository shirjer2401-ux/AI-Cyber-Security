# Synthetic Login Audit Agent

## Agent Name

`login_audit_agent`

## Agent Purpose

`login_audit_agent` is a read-only Chainlit and AG2 assistant built to summarize a fixed, in-memory dataset of synthetic authentication records (`SYNTHETIC_LOGIN_RECORDS`, 8 events across `dana`, `omer`, and `admin_svc`).

- **What it answers:** Total login attempts, successful vs. failed counts, unique source IP addresses, and failure reasons for a specific user, as well as overall event counts and affected users filtered by outcome (`success` or `failed`).
- **Data used:** A static list of 8 synthetic dictionaries in memory with the fields `event_id`, `username`, `status`, `source_ip`, and `reason`.
- **What it cannot conclude:** Because the data is small, synthetic, and isolated in memory, the agent cannot access real user accounts, live production logs, or external threat intelligence. It only aggregates the recorded fields and cannot determine root causes or attacker intent.

## Agent Tools

### `summarize_user_logins(username: str) -> Dict`
- **Purpose:** Summarizes synthetic login activity for a single user instead of returning raw log lines.
- **Expected input:** `username` (`str`) — case-insensitive username (`'dana'`, `'omer'`, or `'admin_svc'`).
- **Returned output:**
  - Valid user: `{"ok": True, "username": str, "total_attempts": int, "successful_logins": int, "failed_logins": int, "unique_source_ips": list[str], "failure_reasons": list[str]}`
  - Unknown user: `{"ok": False, "error": "unknown_user", "message": str}` listing the valid usernames.

### `summarize_logins_by_status(status: str) -> Dict`
- **Purpose:** Counts synthetic login events matching a given outcome across the whole dataset.
- **Expected input:** `status` (`str`) — must be `'success'` or `'failed'` (case-insensitive).
- **Returned output:**
  - Valid status: `{"ok": True, "status": str, "total_matching_events": int, "total_dataset_events": int, "affected_users": list[str]}`
  - Invalid status: `{"ok": False, "error": "invalid_status", "message": str}`

## Example Interaction

### 1. Valid Request (User Summary)
- **Prompt:** `Summarize the login activity for user dana.`
- **Tool Step:** `summarize_user_logins({"username": "dana"})`
- **Returned data:**
  ```json
  {
    "ok": true,
    "username": "dana",
    "total_attempts": 3,
    "successful_logins": 1,
    "failed_logins": 2,
    "unique_source_ips": ["10.0.1.14"],
    "failure_reasons": ["invalid_password"]
  }
  ```
- **Agent response:** Summarized 3 total login attempts for `dana` (1 successful, 2 failed), all from IP `10.0.1.14`, with `invalid_password` as the failure reason.

### 2. Alternative Valid Request (Status Filter)
- **Prompt:** `How many failed login events are in the dataset?`
- **Tool Step:** `summarize_logins_by_status({"status": "failed"})`
- **Returned data:**
  ```json
  {
    "ok": true,
    "status": "failed",
    "total_matching_events": 5,
    "total_dataset_events": 8,
    "affected_users": ["admin_svc", "dana"]
  }
  ```
- **Agent response:** Reported 5 failed login events out of 8 total events in the dataset, involving `admin_svc` and `dana`.

### 3. Invalid Input Test
- **Prompt:** `Summarize the login activity for user unknown_person.`
- **Tool Step:** `summarize_user_logins({"username": "unknown_person"})`
- **Returned data:**
  ```json
  {
    "ok": false,
    "error": "unknown_user",
    "message": "User 'unknown_person' was not found in the synthetic login dataset. Known synthetic users: admin_svc, dana, omer."
  }
  ```
- **Agent response:** Reported the `unknown_user` error and listed the valid usernames (`admin_svc`, `dana`, `omer`) instead of making up records.

### Supplementary Meta-AI Reflection

- **Verification:** I checked the agent's table for `dana` against the raw dictionary returned in the Chainlit `Step` (`total_attempts: 3`, `successful_logins: 1`, `failed_logins: 2`, `unique_source_ips: ['10.0.1.14']`, `failure_reasons: ['invalid_password']`). Every number and string matched the tool output.
- **Challenge:** No unsupported claims showed up in the tool-based replies. When tested with `unknown_person`, the agent relied on the validation error from the function rather than inventing user data.
- **Evidence seeking:** In the same chat session, I asked for additional data: *"Can you check the login summary for admin_svc as well?"* The agent called `summarize_user_logins({"username": "admin_svc"})` and returned 3 attempts, 0 successful, 3 failed from `192.168.50.9` with reasons `account_locked` and `expired_key`.
- **Clarification:**
  - *Original answer:* The agent stated that 5 out of 8 login events were recorded as failures affecting `admin_svc` and `dana`.
  - *My follow-up question:* *"In your previous summary for failed logins, does the count of 5 represent unique users or total individual failed login events across the dataset?"*
  - *Agent reply:* `"I’m here to help with the login audit. Please let me know what information you’d like to see."`
  - *Did it resolve the ambiguity?* No. Since the follow-up did not trigger a new tool call and the system prompt keeps the model focused on tool outputs, it fell back to a generic prompt instead of explaining the previous result.
- **Justification:** I accept the summaries for `dana`, `admin_svc`, and `failed` events because the counts come straight from the Python functions and match the `Step` logs, though I note that follow-up questions without tool calls are not handled well.
- **Reflection / calibration:** Checking the Chainlit `Step` outputs made me confident in using this agent for basic aggregation over the synthetic dataset, while the failed clarification question showed its main limitation: it works well as a strict tool runner, not for open-ended follow-up discussion.