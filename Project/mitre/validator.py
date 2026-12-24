import json
import re
from pathlib import Path
from typing import Any

TECHNIQUE_REGEX = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
QUOTE_REGEX = re.compile(r"[\"“'״]([^\"”'״\n]{8,})[\"”'״]")
EDGE_PUNCT_REGEX = re.compile(r"^[\s\"“'״.,:;!?()\[\]]+|[\s\"“'״.,:;!?()\[\]]+$")


def _normalize_text(text: str) -> str:
    cleaned = EDGE_PUNCT_REGEX.sub("", text or "")
    return re.sub(r"\s+", " ", cleaned).strip().lower()


def load_stix_techniques(stix_path: Path) -> dict[str, dict[str, Any]]:
    data = json.loads(stix_path.read_text(encoding="utf-8"))
    techniques: dict[str, dict[str, Any]] = {}

    for obj in data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        ext_id = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                ext_id = ref["external_id"].strip().upper()
                break
        if not ext_id:
            continue

        phases = [
            p.get("phase_name", "")
            for p in obj.get("kill_chain_phases", [])
            if p.get("phase_name")
        ]
        techniques[ext_id] = {
            "id": ext_id,
            "name": obj.get("name", ""),
            "phases": phases,
            "description": obj.get("description", ""),
        }

    return techniques


def _extract_table_quotes(response_text: str) -> list[str]:
    lines = [line.strip() for line in (response_text or "").splitlines() if "|" in line]
    if len(lines) < 3:
        return []

    headers = [h.strip().lower() for h in lines[0].strip("|").split("|")]
    quote_col_idx = next(
        (i for i, h in enumerate(headers) if "quote" in h or "evidence" in h),
        None,
    )
    if quote_col_idx is None:
        return []

    quotes: list[str] = []
    for row in lines[2:]:
        cells = [c.strip() for c in row.strip("|").split("|")]
        if quote_col_idx < len(cells):
            val = EDGE_PUNCT_REGEX.sub("", cells[quote_col_idx])
            if len(val) >= 8:
                quotes.append(val)
    return quotes


def extract_quotes(response_text: str) -> list[str]:
    quotes = [m.group(1).strip() for m in QUOTE_REGEX.finditer(response_text or "")]
    if not quotes:
        quotes = _extract_table_quotes(response_text)

    seen: set[str] = set()
    unique: list[str] = []
    for q in quotes:
        norm = _normalize_text(q)
        if norm and norm not in seen:
            seen.add(norm)
            unique.append(q)
    return unique


def validate_response(
    source_cti_text: str,
    response_text: str,
    stix_path: Path,
) -> dict[str, Any]:
    techniques_db = load_stix_techniques(stix_path)
    norm_source = _normalize_text(source_cti_text)

    mentioned_ids = sorted(
        set(m.group(0).upper() for m in TECHNIQUE_REGEX.finditer(response_text or ""))
    )
    valid_ids = [tid for tid in mentioned_ids if tid in techniques_db]
    invalid_ids = [tid for tid in mentioned_ids if tid not in techniques_db]

    quotes = extract_quotes(response_text)
    verified_quotes: list[str] = []
    unverified_quotes: list[str] = []

    for q in quotes:
        if _normalize_text(q) in norm_source:
            verified_quotes.append(q)
        else:
            unverified_quotes.append(q)

    passed = (len(invalid_ids) == 0) and (len(unverified_quotes) == 0)

    return {
        "passed": passed,
        "stix_dataset_count": len(techniques_db),
        "mentioned_techniques": mentioned_ids,
        "valid_techniques": valid_ids,
        "invalid_or_missing_techniques": invalid_ids,
        "quotes_checked": len(quotes),
        "verified_quotes": verified_quotes,
        "unverified_quotes": unverified_quotes,
    }


def format_validation_banner(report: dict[str, Any]) -> str:
    status = "PASSED" if report["passed"] else "FAILED / FLAGGED"
    lines = [
        "---",
        f"**Automated Grounding Audit:** `{status}` (STIX local techniques: {report['stix_dataset_count']})",
        f"- Valid STIX IDs: {', '.join(report['valid_techniques']) if report['valid_techniques'] else 'None'}",
    ]
    if report["invalid_or_missing_techniques"]:
        lines.append(
            f"- **Flagged IDs (NOT in local STIX):** {', '.join(report['invalid_or_missing_techniques'])}"
        )
    lines.append(
        f"- Quotes verified verbatim: {len(report['verified_quotes'])}/{report['quotes_checked']}"
    )
    if report["unverified_quotes"]:
        joined = " | ".join(report["unverified_quotes"])
        lines.append(f"- **Flagged quotes (not found in CTI input):** {joined}")
    return "\n".join(lines)