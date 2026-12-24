import csv
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from app.agent.app import MODEL_NAME, STIX_DATASET_PATH, run_cti_agent_with_audit
from mitre.validator import TECHNIQUE_REGEX

MODES = ["baseline", "prompt_only", "full_agent"]


def compute_prf(predicted: set[str], expected: set[str]) -> tuple[float, float, float]:
    if not predicted and not expected:
        return 1.0, 1.0, 1.0
    if not predicted or not expected:
        return 0.0, 0.0, 0.0
    tp = len(predicted & expected)
    precision = tp / len(predicted)
    recall = tp / len(expected)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return precision, recall, f1


def main() -> None:
    cases_path = PROJECT_ROOT / "data" / "cti_samples" / "m4_test_cases.json"
    out_dir = PROJECT_ROOT / "experiments"
    out_dir.mkdir(parents=True, exist_ok=True)

    test_cases = json.loads(cases_path.read_text(encoding="utf-8"))
    stix_data = json.loads(STIX_DATASET_PATH.read_text(encoding="utf-8"))
    stix_meta = stix_data.get("metadata", {})

    raw_records: list[dict] = []
    summary_rows: list[dict] = []

    for mode in MODES:
        precisions, recalls, f1s, latencies = [], [], [], []
        hallucinated_ids_total = 0
        total_mentioned_ids = 0
        unverified_quotes_total = 0
        audit_passes = 0

        for tc in test_cases:
            tc_id = tc["id"]
            text = tc["text"]
            expected = {t.upper() for t in tc.get("expected_techniques", [])}

            t0 = time.perf_counter()
            answer, audit = run_cti_agent_with_audit(text, mode)
            elapsed_s = round(time.perf_counter() - t0, 3)

            mentioned = {m.group(0).upper() for m in TECHNIQUE_REGEX.finditer(answer)}
            p, r, f1 = compute_prf(mentioned, expected)
            hallucinated_in_case = sorted(mentioned - expected)
            unverified_quotes = audit.get("unverified_quotes", [])

            precisions.append(p)
            recalls.append(r)
            f1s.append(f1)
            latencies.append(elapsed_s)
            hallucinated_ids_total += len(hallucinated_in_case)
            total_mentioned_ids += len(mentioned)
            unverified_quotes_total += len(unverified_quotes)
            if audit.get("passed"):
                audit_passes += 1

            raw_records.append({
                "mode": mode,
                "case_id": tc_id,
                "category": tc.get("category"),
                "expected_techniques": sorted(expected),
                "mentioned_techniques": sorted(mentioned),
                "hallucinated_vs_gt": hallucinated_in_case,
                "precision": round(p, 4),
                "recall": round(r, 4),
                "f1": round(f1, 4),
                "latency_s": elapsed_s,
                "audit": audit,
                "response": answer,
            })
            print(f"[{mode}] {tc_id}: P={p:.2f} R={r:.2f} F1={f1:.2f} t={elapsed_s}s")

        n = len(test_cases)
        hallucination_rate = (hallucinated_ids_total / total_mentioned_ids) if total_mentioned_ids else 0.0
        summary_rows.append({
            "mode": mode,
            "cases": n,
            "precision": round(sum(precisions) / n, 4),
            "recall": round(sum(recalls) / n, 4),
            "f1": round(sum(f1s) / n, 4),
            "hallucination_rate_vs_gt": round(hallucination_rate, 4),
            "hallucinated_ids_count": hallucinated_ids_total,
            "unverified_quotes_count": unverified_quotes_total,
            "audit_pass_rate": round(audit_passes / n, 4),
            "avg_latency_s": round(sum(latencies) / n, 3),
        })

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    raw_path = out_dir / f"m4_results_{timestamp}.json"
    latest_raw_path = out_dir / "m4_results_latest.json"
    csv_path = out_dir / "m4_summary.csv"
    md_path = out_dir / "summary.md"

    payload = {
        "timestamp_utc": timestamp,
        "model": MODEL_NAME,
        "stix_dataset": str(STIX_DATASET_PATH.relative_to(PROJECT_ROOT)),
        "stix_metadata": stix_meta,
        "test_cases_file": str(cases_path.relative_to(PROJECT_ROOT)),
        "summary": summary_rows,
        "records": raw_records,
    }
    raw_json = json.dumps(payload, ensure_ascii=False, indent=2)
    raw_path.write_text(raw_json, encoding="utf-8")
    latest_raw_path.write_text(raw_json, encoding="utf-8")

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)

    lines = [
        "# M4 Quantitative Evaluation Summary",
        "",
        f"- **Timestamp (UTC):** `{timestamp}`",
        f"- **Model:** `{MODEL_NAME}`",
        f"- **STIX Dataset:** `{stix_meta.get('dataset_name', 'enterprise-attack-mini-v2')}` ({stix_meta.get('technique_count', 10)} techniques)",
        f"- **Reproduce command:** `PYTHONPATH=. python experiments/run_eval.py`",
        "",
        "| Mode | Precision | Recall | F1 | Hallucination Rate (vs GT) | Unverified Quotes | Audit Pass Rate | Avg Latency (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in summary_rows:
        lines.append(
            f"| `{row['mode']}` | {row['precision']:.3f} | {row['recall']:.3f} | {row['f1']:.3f} | "
            f"{row['hallucination_rate_vs_gt']:.3f} | {row['unverified_quotes_count']} | "
            f"{row['audit_pass_rate']:.3f} | {row['avg_latency_s']:.3f} |"
        )
    md_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Saved: {latest_raw_path}, {csv_path}, {md_path}")


if __name__ == "__main__":
    main()