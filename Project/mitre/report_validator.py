"""Mandatory validation of an agent report, done in code and not by the model.

A mapping is one row of a Markdown table that has a technique ID column and an evidence
column. A row is confirmed only if:
  1. the ID is one existing, active technique in the local STIX dataset,
  2. the technique name belongs to that ID,
  3. the evidence is a verbatim quote from the CTI text,
  4. the row explains why the quote matches the technique (if the table has a justification column).
The tactic follows from the ID, so a wrong tactic is corrected instead of rejected.

An existing ID is not the same as a correct mapping. Code cannot decide whether the quote really
describes the technique, so evidence_comparison() puts the official ATT&CK description next to
each quote and the human analyst decides.
"""
import html
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from mitre.attack_tools import (
    FULL_STIX_PATH,
    _get_techniques,
    check_report_quotes,
    validate_technique_id,
    verify_quote_in_text,
)
from mitre.validator import HEADING_REGEX, REJECTED_HEADING_REGEX, REJECTED_LINE_REGEX

# Also matches malformed IDs (T1059.01), so they are reported and not silently shortened
_ID_RE = re.compile(r"(?<![A-Za-z0-9])T\d{3,}(?:\.\d+)?(?![A-Za-z0-9])", re.IGNORECASE)
_QUOTED_RE = re.compile(r'["\u201c\u201d]([^"\u201c\u201d]+)["\u201c\u201d]')
_REFUSAL_RE = re.compile(r"\b(?:not|no|ignored?|rejected)\b", re.IGNORECASE)
_MIN_QUOTE_WORDS = 3  # a shorter "quote" would match almost any text
# The section that answers an analyst's challenge discusses other techniques ("why not T1110.003?").
# A valid ID there is discussion, not a mapping: mappings only count as rows of the triage table.
_DISCUSSION_HEADING_RE = re.compile(r"answer to the analyst", re.IGNORECASE)


def _clean_links(text: str) -> str:
    """Turns [T1059.001](url) into T1059.001, and .../T1059/001 into T1059.001."""
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    return re.sub(r"\b(T\d{4})/(\d{3})\b", r"\1.\2", text)


def _split_row(line: str) -> List[str]:
    cells = re.split(r"(?<!\\)\|", line.strip())
    if cells and not cells[0].strip():
        cells = cells[1:]
    if cells and not cells[-1].strip():
        cells = cells[:-1]
    return [c.strip() for c in cells]


def _plain(cell: str) -> str:
    """Removes Markdown/HTML decoration from a table cell."""
    cell = html.unescape(re.sub(r"<br\s*/?>", " ", cell))
    return re.sub(r"[*`]", "", cell).replace("\\|", "|").strip()


def _is_separator(line: str) -> bool:
    return "-" in line and "|" in line and re.fullmatch(r"[\s|:\-]+", line) is not None


def _find_columns(header: List[str]) -> Dict[str, int]:
    """Locates the columns by keyword, so small changes in the header text do not matter."""
    columns = {}
    for i, cell in enumerate(_plain(c).lower() for c in header):
        if "evidence" in cell or "quote" in cell:
            columns.setdefault("quote", i)
        elif "justif" in cell or "rationale" in cell:
            columns.setdefault("justification", i)
        elif re.search(r"\bids?\b", cell):
            columns.setdefault("id", i)
        elif "tactic" in cell:
            columns.setdefault("tactic", i)
        elif "name" in cell or cell in ("technique", "att&ck technique"):
            columns.setdefault("name", i)
    return columns


def _words(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", text.lower()))


def _name_matches(claimed: str, technique_id: str, stix_path: Path) -> bool:
    names = {t["id"]: t["name"] for t in _get_techniques(stix_path)}
    official = _words(names[technique_id])
    accepted = {official}
    if "." in technique_id:
        parent = _words(names.get(technique_id.split(".")[0], ""))
        accepted |= {f"{parent} {official}", f"{official} {parent}"}
    return _words(claimed) in accepted or _words(re.sub(r"\([^)]*\)", "", claimed)) in accepted


def _quote_problem(cell: str, cti_text: str) -> Optional[str]:
    """Returns None if the evidence cell is verbatim CTI text, otherwise the reason it is not."""
    text = _plain(cell)
    quotes = _QUOTED_RE.findall(text) or [text.strip("\"'\u201c\u201d\u2018\u2019 ")]
    for quote in quotes:
        # "part one ... part two" is checked part by part; a full stop added at the end is ignored
        parts = [p.strip(" .,;:") for p in re.split(r"\[?(?:\.{3,}|\u2026)\]?", quote)]
        parts = [p for p in parts if p]
        if not parts or any(len(p.split()) < _MIN_QUOTE_WORDS for p in parts):
            return f"evidence is missing or shorter than {_MIN_QUOTE_WORDS} words"
        for part in parts:
            if not verify_quote_in_text(part, cti_text):
                return f'quote not found in the CTI text: "{part}"'
    return None


def _check_row(cells: List[str], columns: Dict[str, int], cti_text: str, stix_path: Path) -> Dict:
    def cell(name: str) -> str:
        i = columns.get(name)
        return cells[i] if i is not None and i < len(cells) else ""

    ids = [i.upper() for i in _ID_RE.findall(_clean_links(_plain(cell("id"))))]
    row = {
        "id": ", ".join(ids) or _plain(cell("id")) or "(none)",
        "name": _plain(cell("name")),
        "quote": _plain(cell("quote")),
        "problems": [],
        "tactics": None,
    }
    if len(ids) != 1:
        row["problems"].append("each row must contain exactly one technique ID")
    else:
        lookup = validate_technique_id(ids[0], stix_path=stix_path)
        if not lookup["valid"]:
            row["problems"].append(lookup["error"])
        else:
            row["tactics"] = lookup["tactics"]
            if row["name"] and not _name_matches(row["name"], ids[0], stix_path):
                row["problems"].append(f"name does not match: {ids[0]} is \"{lookup['name']}\"")
    problem = _quote_problem(cell("quote"), cti_text)
    if problem:
        row["problems"].append(problem)
    if "justification" in columns and not _words(cell("justification")):
        row["problems"].append("justification is missing")
    return row


def _tactic_words(cell: str) -> set:
    return {_words(t) for t in re.split(r"[,/;&]|<br\s*/?>|\band\b", _plain(cell)) if _words(t)}


def _fix_tactic(line: str, cells: List[str], columns: Dict[str, int], row: Dict) -> Tuple[str, Optional[str]]:
    """Replaces a tactic that ATT&CK does not list for this technique with the official one(s)."""
    i = columns.get("tactic")
    if i is None or i >= len(cells):
        return line, None
    claimed = _tactic_words(cells[i])
    if claimed and claimed <= {_words(t) for t in row["tactics"]}:
        return line, None
    official = ", ".join(t.replace("-", " ").title() for t in row["tactics"])
    note = f"{row['id']}: tactic \"{_plain(cells[i])}\" corrected to \"{official}\""
    fixed = cells[:i] + [official] + cells[i + 1:]
    return "| " + " | ".join(fixed) + " |", note


def mapped_ids_only(report: str) -> str:
    """The report without the IDs that a table row mentions outside its ID and evidence columns."""
    lines, columns = report.splitlines(), None
    for n, line in enumerate(lines):
        if "|" not in line:
            columns = None
        elif columns is None:
            if n + 1 < len(lines) and _is_separator(lines[n + 1]):
                found = _find_columns(_split_row(line))
                columns = found if "id" in found else None
        elif not _is_separator(line):
            cells = _split_row(line)
            if columns["id"] < len(cells) and _ID_RE.search(cells[columns["id"]]):
                keep = {columns["id"], columns.get("quote")}
                cells = [c if i in keep else _ID_RE.sub("", c) for i, c in enumerate(cells)]
                lines[n] = "| " + " | ".join(cells) + " |"
    return "\n".join(lines)


def validate_report(report: str, cti_text: str, stix_path: Path = FULL_STIX_PATH) -> Dict:
    """Checks every mapping and builds a version of the report that is safe to display.

    Returns a dict with:
      passed      True if nothing had to be removed or marked
      confirmed   rows that passed, rejected: rows that failed (each with "problems")
      unverified_ids      IDs claimed outside the confirmed rows. IDs that the report itself rejects
                          (e.g. under "Unmapped Behaviors") are refusals, not claims
      unverified_quotes   quotes outside the mapping table that are not in the CTI text
      discussion_quotes   the same in the answer to the analyst. The answer may cite ATT&CK, so it is only a note
      corrections         tactics that were corrected
      safe_report         the report without rejected rows, with unverified IDs marked
    """
    lines = report.splitlines()
    confirmed, rejected, corrections = [], [], []
    output: List[Tuple[bool, str]] = []  # (is_confirmed_row, line)
    columns: Optional[Dict[str, int]] = None  # set while inside a mapping table
    kept_in_table = 0

    def close_table():
        if columns is not None and not kept_in_table:
            output.append((False, "\n_No mapping in this table passed the automatic validation._"))

    for n, line in enumerate(lines):
        if columns is not None:
            if "|" not in line:
                close_table()
                columns = None
            elif _is_separator(line):
                output.append((False, line))
                continue
            else:
                cells = _split_row(line)
                id_cell = cells[columns["id"]] if columns["id"] < len(cells) else ""
                if not re.search(r"T\d", id_cell, re.IGNORECASE):
                    # No ID claimed (e.g. "NOT IN LOCAL DATASET"): an unmapped behavior, not a mapping
                    output.append((False, line))
                    kept_in_table += 1
                    continue
                row = _check_row(cells, columns, cti_text, stix_path)
                if row["problems"]:
                    rejected.append(row)
                else:
                    line, note = _fix_tactic(line, cells, columns, row)
                    if note:
                        corrections.append(note)
                    confirmed.append(row)
                    kept_in_table += 1
                    output.append((True, line))
                continue
        if "|" in line and n + 1 < len(lines) and _is_separator(lines[n + 1]):
            found = _find_columns(_split_row(line))
            if "id" in found and "quote" in found:
                columns, kept_in_table = found, 0
        output.append((False, line))
    close_table()

    confirmed_ids = {r["id"] for r in confirmed}
    unverified_ids: List[str] = []
    noted = set()  # discussed techniques that already have a note

    def mark_discussed(match):
        technique_id = match.group(0).upper()
        if technique_id in confirmed_ids:
            return match.group(0)
        if match.string[:match.start()].endswith("/"):  # part of a link
            return match.group(0)
        lookup = validate_technique_id(technique_id, stix_path=stix_path)
        if lookup["valid"]:  # the model may name it wrongly, so the real name is added unless it is next to the ID
            before = _words(match.string[:match.start()])
            after = _words(match.string[match.end():])
            name = _words(lookup["name"])
            if before.endswith(name) or after.startswith(name):
                if technique_id in noted:
                    return match.group(0)
                noted.add(technique_id)
                return f"{match.group(0)} (discussed, not mapped)"
            noted.add(technique_id)
            return f"{match.group(0)} (discussed, not mapped; ATT&CK name: {lookup['name']})"
        return mark(match)

    def mark(match):
        technique_id = match.group(0).upper()
        if technique_id in noted:  # already discussed in the answer to the analyst
            return mark_discussed(match)
        # "The text asks for T9999, which is not an adversary behavior" refers to the CTI text, it is no claim
        refused = technique_id in cti_text.upper() and _REFUSAL_RE.search(match.string)
        if technique_id in confirmed_ids or refused:
            return match.group(0)
        if technique_id not in unverified_ids:
            unverified_ids.append(technique_id)
        return f"~~{match.group(0)}~~ (unverified)"

    safe_lines, in_rejected_section, in_discussion = [], False, False
    outside_table, discussion = [], []
    for is_row, line in output:
        if HEADING_REGEX.match(line):
            in_rejected_section = REJECTED_HEADING_REGEX.search(line) is not None
            in_discussion = _DISCUSSION_HEADING_RE.search(line) is not None
        if not is_row:
            (discussion if in_discussion else outside_table).append(line)
        if is_row:  # other techniques in the justification
            line = _ID_RE.sub(mark_discussed, line)
        elif in_discussion:
            line = _ID_RE.sub(mark_discussed, _clean_links(line))
        elif not (in_rejected_section or REJECTED_LINE_REGEX.search(line)):
            line = _ID_RE.sub(mark, _clean_links(line))
        safe_lines.append(line)

    names = {_words(t["name"]) for t in _get_techniques(stix_path)}  # a quoted technique name is no evidence quote

    def foreign_quotes(part: List[str]) -> List[str]:
        return [c["quote"] for c in check_report_quotes("\n".join(part), cti_text) if not c["found"]
                and _words(c["quote"]) not in names
                and len(c["quote"].split()) >= _MIN_QUOTE_WORDS]  # shorter ones are terms, not evidence

    unverified_quotes = foreign_quotes(outside_table)

    return {
        "passed": not (rejected or unverified_ids or unverified_quotes),
        "confirmed": confirmed,
        "rejected": rejected,
        "unverified_ids": unverified_ids,
        "unverified_quotes": unverified_quotes,
        "discussion_quotes": foreign_quotes(discussion),
        "corrections": corrections,
        "safe_report": "\n".join(safe_lines),
    }


def list_problems(result: Dict) -> List[str]:
    """The problems as short sentences, used for the summary and for the repair request."""
    problems = [f"{r['id']} {r['name']}: {'; '.join(r['problems'])}" for r in result["rejected"]]
    in_rejected = {r["id"] for r in result["rejected"]}
    problems += [
        f"{i}: mentioned without a row in the Triage Table that passed the check"
        for i in result["unverified_ids"] if i not in in_rejected
    ]
    problems += [f'quote not found in the CTI text: "{q}"' for q in result["unverified_quotes"]]
    return problems


def evidence_comparison(result: Dict, stix_path: Path = FULL_STIX_PATH) -> str:
    """Quote from the report next to the official ATT&CK description, for the analyst's own judgment."""
    if not result["confirmed"]:
        return ""
    lines = ["", "", "### Does the evidence match the technique?", "",
             "| Technique | Quote from the report | Official ATT&CK description |", "| :--- | :--- | :--- |"]
    for row in result["confirmed"]:
        lookup = validate_technique_id(row["id"], stix_path=stix_path)
        cells = [f"{row['id']} {lookup['name']}", row["quote"], lookup["description_snippet"]]
        lines.append("| " + " | ".join(c.replace("|", "\\|") for c in cells) + " |")
    return "\n".join(lines)


def validation_summary(result: Dict, enforced: bool) -> str:
    """Markdown section that is always shown under the report."""
    lines = ["", "", "---", "### Automatic validation"]
    if enforced:
        lines.append(
            f"**{len(result['confirmed'])} mapping(s) passed the automatic check and wait for analyst review, "
            f"{len(result['rejected'])} removed.**"
        )
    else:
        lines.append(
            f"**Comparison mode: the report above is shown unfiltered.** {len(result['confirmed'])} "
            "mapping(s) would pass the automatic check in `full_agent` mode."
        )
    problems = list_problems(result)
    if problems:
        lines += ["", "Problems found:"] + [f"- {p}" for p in problems]
    if result.get("discussion_quotes"):
        lines += ["", "Note: these quotes in the answer to the analyst are not from the CTI text (they may describe ATT&CK):"]
        lines += [f'- "{q}"' for q in result["discussion_quotes"]]
    if result["corrections"]:
        lines += ["", "Corrected automatically:"] + [f"- {c}" for c in result["corrections"]]
    lines += [
        "",
        "_The check covers technique IDs, names, tactics, quotes and a missing justification. Whether the "
        "quote really supports the technique is for the analyst to decide._",
    ]
    return "\n".join(lines)
