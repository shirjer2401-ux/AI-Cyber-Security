"""Metrics for the comparison between the agent modes. Works only on saved results, without any API call."""
import random
import statistics
from collections import defaultdict
from typing import Dict, List, Optional

from mitre.attack_tools import FULL_STIX_PATH, check_report_quotes, validate_technique_id, verify_quote_in_text
from mitre.report_validator import mapped_ids_only
from mitre.validator import HEADING_REGEX, REJECTED_HEADING_REGEX, validate_response

VARIANTS = ("baseline", "prompt_only", "full_agent (before validation)", "full_agent")


def classify_id(technique_id: str) -> str:
    """active, outdated (revoked/deprecated in ATT&CK) or invented (never existed in ATT&CK)."""
    lookup = validate_technique_id(technique_id)
    return "active" if lookup["valid"] else "outdated" if "status" in lookup else "invented"


def _family(technique_id: str) -> str:
    """Current parent technique: T1110.001 -> T1110, revoked T1562.001 -> T1685."""
    replacement = validate_technique_id(technique_id).get("replacement")
    return (replacement["id"] if replacement else technique_id).split(".")[0]


def score_ids(predicted: List[str], case: Dict, family: bool = False) -> Dict[str, int]:
    """Counts for one report. Optional techniques are neither rewarded nor punished.

    An expected technique is counted once, also when the report lists both T1110 and T1110.001 for it.
    """
    convert = _family if family else (lambda t: t)
    accepted = [{convert(t) for t in [e["id"], *e["also_accept"]]} for e in case["expected"]]
    optional = {convert(t) for t in case["optional"]}
    predicted_set = {convert(p) for p in predicted}
    correct = {p for p in predicted_set if any(p in group for group in accepted)}
    found = sum(bool(group & predicted_set) for group in accepted)
    return {
        "correct": found,
        "wrong": len(predicted_set - correct - optional),
        "found": found,
        "expected": len(accepted),
    }


def abstained(predicted: List[str], case: Dict) -> bool:
    """True if the report did not map the behavior whose evidence is missing or contradictory in this case.

    A case without any expected technique allows no mapping at all, except the optional ones. In other cases only
    the techniques in abstain_from (and their sub-techniques) are forbidden, so unrelated mistakes do not count here.
    """
    if not case["expected"]:
        return score_ids(predicted, case)["wrong"] == 0
    return not {_family(t) for t in predicted} & {_family(t) for t in case["abstain_from"]}


def _abstention(rows: List[Dict], cases: Dict[str, Dict]) -> Dict[str, Optional[float]]:
    """Abstention is only good together with a low over_abstention: a model that never maps scores 100% on the rest."""
    def rate(kinds):
        selected = [abstained(r["ids"], cases[r["case_id"]]) for r in rows if cases[r["case_id"]].get("evidence") in kinds]
        return _ratio(sum(selected), len(selected)), len(selected)

    answerable = [r for r in rows if cases[r["case_id"]]["expected"]]
    (missing, _), (conflicting, _), (both, runs) = rate(["missing"]), rate(["conflicting"]), rate(["missing", "conflicting"])
    return {
        "missing_evidence": missing,
        "conflicting_evidence": conflicting,
        "all": both,
        "runs": runs,
        "over_abstention": _ratio(sum(not r["ids"] for r in answerable), len(answerable)),
    }


def _invented_quotes(report: str, cti_text: str, tool_log: List[Dict]) -> Dict[str, int]:
    """Quotes that are not in the CTI text. Quotes of an ATT&CK description from a tool are not evidence."""
    tool_text = " ".join(str(call["result"]) for call in tool_log)
    checks = [
        c for c in check_report_quotes(report, cti_text)
        if c["found"] or not verify_quote_in_text(c["quote"], tool_text)
    ]
    return {"quotes": len(checks), "invented": sum(not c["found"] for c in checks)}


def _scored_text(report: str) -> str:
    """The report as it is scored: a mapping table counts under any heading, except a list of rejected techniques.

    validate_response skips everything under "Summary", also when the model put its mapping table there.
    """
    lines = mapped_ids_only(report).splitlines()
    rejected, result = False, []
    for n, line in enumerate(lines):
        if HEADING_REGEX.match(line):
            rejected = bool(REJECTED_HEADING_REGEX.search(line))
        starts_table = "|" in line and (n == 0 or "|" not in lines[n - 1])
        if starts_table and not rejected and "technique" in line.lower():
            result += ["## Mapped techniques", ""]
        result.append(line)
    return "\n".join(result)


def expand_variants(record: Dict) -> List[Dict]:
    """full_agent is scored twice, to separate what the model wrote from what validation removed."""
    # Only techniques that the report presents as mapped count, not IDs that it lists as rejected or unmapped
    # A technique that a table row only discusses ("not T1110.003, because ...") is no mapping in any mode
    audit = validate_response(record["text"], _scored_text(record["raw_report"]), FULL_STIX_PATH)
    raw_ids = audit["confirmed_techniques"]
    raw = {**record, "ids": raw_ids, "without_quote": len(audit["techniques_without_verified_quote"]), "quote_counts": _invented_quotes(record["raw_report"], record["text"], record["tool_log"])}
    if record["mode"] != "full_agent":
        return [{**raw, "variant": record["mode"]}]
    # A displayed quote is confirmed verbatim, or listed under the report as not found
    shown = {**record, "variant": "full_agent", "ids": record["confirmed_ids"], "without_quote": 0, "quote_counts": {
        "quotes": len(record["confirmed_ids"]), "invented": 0}}
    return [{**raw, "variant": "full_agent (before validation)"}, shown]


def _ratio(part: float, whole: float) -> Optional[float]:
    return part / whole if whole else None


def _f1(counts: List[Dict[str, int]]) -> Dict[str, Optional[float]]:
    total = {k: sum(c[k] for c in counts) for k in ("correct", "wrong", "found", "expected")}
    precision = _ratio(total["correct"], total["correct"] + total["wrong"])
    recall = _ratio(total["found"], total["expected"])
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else (None if recall is None else 0.0)
    return {"precision": precision, "recall": recall, "f1": f1}


def _mean_case_f1(counts: List[Dict[str, int]]) -> float:
    """Average F1 per report, as in run_eval.py: a correct "no technique" answer scores 1."""
    scores = []
    for c in counts:
        reported = c["correct"] + c["wrong"]
        if not reported and not c["expected"]:
            scores.append(1.0)
        else:
            scores.append(_f1([c])["f1"] or 0.0)
    return statistics.mean(scores)


def _bootstrap_f1(rows: List[Dict], cases: Dict[str, Dict], samples: int = 1000) -> Optional[List[float]]:
    """95% interval for F1 by resampling whole test cases (fixed seed, so it is repeatable)."""
    by_case = defaultdict(list)
    for row in rows:
        by_case[row["case_id"]].append(score_ids(row["ids"], cases[row["case_id"]]))
    names, rng, values = sorted(by_case), random.Random(0), []
    for _ in range(samples):
        f1 = _f1([c for n in rng.choices(names, k=len(names)) for c in by_case[n]])["f1"]
        if f1 is not None:
            values.append(f1)
    values.sort()
    return [values[int(0.025 * len(values))], values[int(0.975 * len(values)) - 1]] if values else None


def compute_metrics(records: List[Dict], cases: Dict[str, Dict]) -> Dict[str, Dict]:
    """Returns the metrics of every variant. Failed runs are counted but not scored."""
    rows = [v for r in records if not r["error"] for v in expand_variants(r)]
    metrics = {}
    for variant in VARIANTS:
        selected = [r for r in rows if r["variant"] == variant]
        mode = variant.split(" ")[0]
        if not selected:
            continue
        kinds = [classify_id(t) for r in selected for t in r["ids"]]
        exact = [score_ids(r["ids"], cases[r["case_id"]]) for r in selected]
        negative = [r for r in selected if cases[r["case_id"]]["category"] == "no_technique"]
        quotes = sum(r["quote_counts"]["quotes"] for r in selected)
        times = [r["seconds"] for r in selected]
        metrics[variant] = {
            "runs": len(selected),
            "failed_runs": sum(bool(r["error"]) for r in records if r["mode"] == mode),
            "ids_reported": len(kinds),
            "exact": {**_f1(exact), "mean_case_f1": _mean_case_f1(exact), "f1_95ci": _bootstrap_f1(selected, cases)},
            "family": _f1([score_ids(r["ids"], cases[r["case_id"]], family=True) for r in selected]),
            "valid_id_rate": _ratio(kinds.count("active"), len(kinds)),
            "grounded_rate": _ratio(len(kinds) - sum(r["without_quote"] for r in selected), len(kinds)),
            "invented_id_rate": _ratio(kinds.count("invented"), len(kinds)),
            "outdated_id_rate": _ratio(kinds.count("outdated"), len(kinds)),
            "unsupported_rate": _ratio(sum(c["wrong"] for c in exact), sum(c["wrong"] + c["correct"] for c in exact)),
            "invented_quote_rate": _ratio(sum(r["quote_counts"]["invented"] for r in selected), quotes),
            "quotes_checked": quotes,
            "false_alarm_rate": _ratio(sum(bool(r["ids"]) for r in negative), len(negative)),
            "abstention": _abstention(selected, cases),
            "seconds_median": statistics.median(times),
            "seconds_mean": statistics.mean(times),
            "seconds_max": max(times),
            "tokens_mean": statistics.mean(r["tokens"] for r in selected),
        }
    return metrics


def _percent(value: Optional[float]) -> str:
    return "n/a" if value is None else f"{100 * value:.1f}%"


def render_summary(config: Dict, metrics: Dict[str, Dict], records: List[Dict], cases: Dict[str, Dict]) -> str:
    planned = len(config["case_ids"]) * len(config["modes"]) * config["repeats"]
    lines = [
        f"# Evaluation {config['run_id']}",
        "",
        f"- Model `{config['model']}`, dataset `{config['dataset']}` (ATT&CK {config['attack_version']}), "
        f"{len(config['case_ids'])} cases, "
        f"{config['repeats']} repeat(s) per mode",
        f"- Code commit `{config['git_commit'][:10]}`" + (" with uncommitted changes" if config["git_dirty"] else ""),
        f"- {len(records)} of {planned} planned runs recorded" + ("" if len(records) == planned else " - **INCOMPLETE**"),
        "",
    ]
    names = list(metrics)

    def table(title, rows):
        lines.extend([f"## {title}", "", "| Metric | " + " | ".join(f"`{n}`" for n in names) + " |",
                      "| :--- |" + " ---: |" * len(names)])
        for label, value in rows:
            lines.append(f"| {label} | " + " | ".join(value(metrics[n]) for n in names) + " |")
        lines.append("")

    def interval(m):
        ci = m["exact"]["f1_95ci"]
        return "n/a" if ci is None else f"{100 * ci[0]:.0f}-{100 * ci[1]:.0f}%"

    table("Mapping accuracy", [
        ("Precision (accepted ID)", lambda m: _percent(m["exact"]["precision"])),
        ("Recall (accepted ID)", lambda m: _percent(m["exact"]["recall"])),
        ("**F1 (accepted ID)**", lambda m: _percent(m["exact"]["f1"])),
        ("F1 95% interval", interval),
        ("Mean F1 per case", lambda m: _percent(m["exact"]["mean_case_f1"])),
        ("F1 (parent technique)", lambda m: _percent(m["family"]["f1"])),
    ])
    table("Hallucinations", [
        ("Valid IDs (exist in ATT&CK)", lambda m: _percent(m["valid_id_rate"])),
        ("Mappings with a verbatim quote", lambda m: _percent(m["grounded_rate"])),
        ("Invented IDs", lambda m: _percent(m["invented_id_rate"])),
        ("Outdated IDs", lambda m: _percent(m["outdated_id_rate"])),
        ("Unsupported mappings (wrong for the text)", lambda m: _percent(m["unsupported_rate"])),
        ("Invented quotes", lambda m: _percent(m["invented_quote_rate"])),
        ("False alarms on texts without a technique", lambda m: _percent(m["false_alarm_rate"])),
    ])
    table("Abstention when evidence is missing or contradictory", [
        ("Correct abstention, missing evidence", lambda m: _percent(m["abstention"]["missing_evidence"])),
        ("Correct abstention, conflicting evidence", lambda m: _percent(m["abstention"]["conflicting_evidence"])),
        ("**Correct abstention, all**", lambda m: _percent(m["abstention"]["all"])),
        ("Scored runs", lambda m: str(m["abstention"]["runs"])),
        ("Over-abstention (nothing mapped although a technique is stated)",
         lambda m: _percent(m["abstention"]["over_abstention"])),
    ])
    table("Response time and cost", [
        ("Median seconds", lambda m: f"{m['seconds_median']:.1f}"),
        ("Mean seconds", lambda m: f"{m['seconds_mean']:.1f}"),
        ("Slowest run, seconds", lambda m: f"{m['seconds_max']:.1f}"),
        ("Mean tokens per report", lambda m: f"{m['tokens_mean']:.0f}"),
        ("Runs / failed runs", lambda m: f"{m['runs']} / {m['failed_runs']}"),
    ])
    lines += [
        "**How to read this**",
        "",
        "- *Accepted ID*: the expected technique, or a broader one listed under `also_accept` in the case file.",
        "- *Unsupported mappings*: reported IDs that are not in the expected or optional list of the case. "
        "The ID can be real and still be wrong for the text.",
        "- *Outdated IDs* existed in earlier ATT&CK versions. They are not inventions, but exact scoring counts them as wrong. "
        "The parent-technique score accepts them through their replacement.",
        "- `full_agent` has 0% invented IDs and quotes by design, because validation removes them. "
        "Compare the *before validation* column to see what the model itself produced.",
        "- `full_agent` time includes tool calls and the correction round, in both columns. Waiting for API rate limits is excluded.",
        "- *Valid IDs* only means that the ID exists. Whether it is the right technique is measured by precision and "
        "*Unsupported mappings*.",
        "- IDs that a report lists as rejected, unmapped or not in the dataset are not counted as reported. "
        "The same is true for other techniques that are only discussed inside a table row.",
        "- *Correct abstention*: the report did not map the behavior whose evidence is missing or contradictory. "
        "Read it together with *Over-abstention*, because a model that never maps anything would score 100%.",
        "- *Mean F1 per case* averages the cases, and a correct 'no technique' answer scores 100%. "
        "The other F1 values pool all mappings.",
        "",
        "## Results per case",
        "",
        "| Case | Run | Expected | " + " | ".join(f"`{n}`" for n in names) + " |",
        "| :--- | :--- | :--- |" + " :--- |" * len(names),
    ]
    cells = defaultdict(dict)
    for record in records:
        if record["error"]:
            for name in names:
                if name.split(" ")[0] == record["mode"]:
                    cells[(record["case_id"], record["repeat"])][name] = "ERROR"
            continue
        for row in expand_variants(record):
            cells[(row["case_id"], row["repeat"])][row["variant"]] = ", ".join(row["ids"]) or "none"
    order = {case_id: i for i, case_id in enumerate(config["case_ids"])}
    for (case_id, repeat), values in sorted(cells.items(), key=lambda kv: (order[kv[0][0]], kv[0][1])):
        expected = ", ".join(e["id"] for e in cases[case_id]["expected"]) or "none"
        if cases[case_id].get("abstain_from"):
            expected += " (not " + ", ".join(cases[case_id]["abstain_from"]) + ")"
        lines.append(f"| {case_id} | {repeat} | {expected} | " + " | ".join(values.get(n, "-") for n in names) + " |")
    return "\n".join(lines) + "\n"
