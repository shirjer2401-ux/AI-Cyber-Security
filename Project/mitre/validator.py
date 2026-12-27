import json
import re
from pathlib import Path
from typing import Any

TECHNIQUE_REGEX = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
QUOTE_REGEX = re.compile(r"[\"“״]([^\"“”״\n]{8,})[\"”״]")
ELLIPSIS_REGEX = re.compile(r"…|\.{3,}|\[\s*(?:…|\.{3,})\s*\]")
HEADING_REGEX = re.compile(r"^\s*(?:#{1,6}\s+.+|\*\*[^*]+\*\*:?)\s*$")
# Sections that list rejected / unmapped items rather than confirmed mappings.
REJECTED_HEADING_REGEX = re.compile(
    r"unmapped|not[\s-]+(?:in|supported|mapped|confirmed)|unsupported|unconfirmed|rejected|ignored",
    re.IGNORECASE,
)
TECHNIQUE_HEADING_REGEX = re.compile(r"technique|mapping|mapped|T\d{4}", re.IGNORECASE)
NON_MAPPING_HEADING_REGEX = re.compile(r"summary|notes?\b|conclusion", re.IGNORECASE)
REJECTED_LINE_REGEX = re.compile(r"not in (?:the )?(?:local )?dataset", re.IGNORECASE)
CHAR_MAP = str.maketrans({"‑": "-", "‐": "-", "–": "-", "’": "'", "‘": "'", "\u00a0": " ", "\u202f": " "})
EDGE_PUNCT_REGEX = re.compile(r"^[\s\"“'״.,:;!?()\[\]]+|[\s\"“'״.,:;!?()\[\]]+$")


def _normalize_text(text: str) -> str:
    # Markdown emphasis added by the model is formatting, not a change to the quote.
    cleaned = re.sub(r"\*+|`", "", (text or "").translate(CHAR_MAP))
    cleaned = EDGE_PUNCT_REGEX.sub("", cleaned)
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


def extract_confirmed_section(response_text: str) -> str:
    """Return only the parts of a response that present techniques as mapped.

    Summary/unmapped sections and lines marked NOT IN (LOCAL) DATASET are dropped,
    so an ID the agent explicitly rejected is not counted as one it asserted.
    """
    keep = True
    kept: list[str] = []
    for line in (response_text or "").splitlines():
        if HEADING_REGEX.match(line):
            if REJECTED_HEADING_REGEX.search(line):
                keep = False
            elif TECHNIQUE_HEADING_REGEX.search(line):
                keep = True
            elif NON_MAPPING_HEADING_REGEX.search(line):
                keep = False
        if keep and not REJECTED_LINE_REGEX.search(line):
            kept.append(line)
    return "\n".join(kept)


def extract_confirmed_ids(response_text: str) -> set[str]:
    section = extract_confirmed_section(response_text)
    return {m.group(0).upper() for m in TECHNIQUE_REGEX.finditer(section)}


def is_verbatim(quote: str, norm_source: str) -> bool:
    """Check a quote against the source; text elided with '...' is checked piece by piece."""
    parts = [_normalize_text(p) for p in ELLIPSIS_REGEX.split(quote)]
    parts = [p for p in parts if p]
    return bool(parts) and all(p in norm_source for p in parts)


def _ids_with_evidence(section: str, norm_source: str) -> set[str]:
    """IDs followed (before the next ID) by at least one verbatim quote."""
    matches = list(TECHNIQUE_REGEX.finditer(section))
    supported: set[str] = set()
    for i, m in enumerate(matches):
        end = matches[i + 1].start() if i + 1 < len(matches) else len(section)
        segment = section[m.end():end]
        candidates = [q.group(1) for q in QUOTE_REGEX.finditer(segment)]
        candidates += segment.split("|")  # unquoted table cells
        if any(len(_normalize_text(c)) >= 8 and is_verbatim(c, norm_source) for c in candidates):
            supported.add(m.group(0).upper())
    return supported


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
    completed: bool = True,
) -> dict[str, Any]:
    """Audit the techniques a response asserts. `completed` is False if no answer was produced."""
    techniques_db = load_stix_techniques(stix_path)
    norm_source = _normalize_text(source_cti_text)

    mentioned_ids = sorted(
        set(m.group(0).upper() for m in TECHNIQUE_REGEX.finditer(response_text or ""))
    )
    section = extract_confirmed_section(response_text)
    confirmed_ids = sorted(extract_confirmed_ids(response_text))
    valid_ids = [tid for tid in confirmed_ids if tid in techniques_db]
    invalid_ids = [tid for tid in confirmed_ids if tid not in techniques_db]
    supported = _ids_with_evidence(section, norm_source)
    missing_evidence = [tid for tid in confirmed_ids if tid not in supported]

    # With nothing confirmed there is no evidence quote to check.
    quotes = extract_quotes(section) if confirmed_ids else []
    verified_quotes: list[str] = []
    unverified_quotes: list[str] = []

    for q in quotes:
        if is_verbatim(q, norm_source):
            verified_quotes.append(q)
        else:
            unverified_quotes.append(q)

    completed = completed and bool((response_text or "").strip())
    passed = completed and not (invalid_ids or unverified_quotes or missing_evidence)

    return {
        "passed": passed,
        "completed": completed,
        "stix_dataset_count": len(techniques_db),
        "mentioned_techniques": mentioned_ids,
        "confirmed_techniques": confirmed_ids,
        "valid_techniques": valid_ids,
        "invalid_or_missing_techniques": invalid_ids,
        "techniques_without_verified_quote": missing_evidence,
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
    if not report["completed"]:
        lines.append("- **No final answer was produced by the agent.**")
    if report["techniques_without_verified_quote"]:
        lines.append(
            "- **Techniques without a verified quote:** "
            + ", ".join(report["techniques_without_verified_quote"])
        )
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