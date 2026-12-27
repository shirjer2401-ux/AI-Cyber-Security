"""Builds data/enterprise-attack.json from the official MITRE ATT&CK STIX release.

The release is pinned by version and SHA-256, so running this script again always
produces the same file. The result keeps every Enterprise technique but only the fields
the agent uses (the full release is about 55 MB). Revoked and deprecated techniques are
kept without a description, so the validator can tell an outdated ID from an invented one.

Usage (from the Project/ folder):
    python scripts/build_stix_dataset.py                  # download the pinned release
    python scripts/build_stix_dataset.py --source X.json  # use a file you already have
"""
import argparse
import hashlib
import json
import re
import urllib.request
from pathlib import Path

ATTACK_VERSION = "20.1"
SOURCE_SHA256 = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
SOURCE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    f"enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json"
)
OUTPUT = Path(__file__).resolve().parent.parent / "data" / "enterprise-attack.json"

KEEP_FIELDS = (
    "type", "spec_version", "id", "created", "modified", "name", "kill_chain_phases",
    "revoked", "x_mitre_deprecated", "x_mitre_is_subtechnique", "x_mitre_platforms", "x_mitre_version",
)


def clean_description(text: str) -> str:
    """Removes citation markers, HTML tags and link targets, which only cost tokens."""
    text = re.sub(r"\(Citation: [^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"</?(?:code|br|p)\s*/?>", "", text)
    return " ".join(text.split())


def slim_technique(obj: dict) -> dict:
    out = {k: obj[k] for k in KEEP_FIELDS if k in obj}
    out["external_references"] = [
        r for r in obj.get("external_references", []) if r.get("source_name") == "mitre-attack"
    ]
    if not obj.get("revoked") and not obj.get("x_mitre_deprecated"):
        out["description"] = clean_description(obj.get("description", ""))
    return out


def build(source: dict) -> dict:
    techniques = [o for o in source["objects"] if o["type"] == "attack-pattern"]
    technique_ids = {o["id"] for o in techniques}
    collection = next(o for o in source["objects"] if o["type"] == "x-mitre-collection")
    objects = [{k: collection[k] for k in ("type", "spec_version", "id", "modified", "name", "x_mitre_version")}]
    objects += [o for o in source["objects"] if o["type"] == "marking-definition"]
    objects += sorted((slim_technique(o) for o in techniques), key=lambda o: o["external_references"][0]["external_id"])
    objects += sorted(
        (
            {k: o[k] for k in ("type", "spec_version", "id", "relationship_type", "source_ref", "target_ref")}
            for o in source["objects"]
            if o["type"] == "relationship" and o["relationship_type"] == "revoked-by" and o["source_ref"] in technique_ids
        ),
        key=lambda o: o["id"],
    )
    return {"type": "bundle", "id": source["id"], "objects": objects}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, help="local copy of the official release")
    args = parser.parse_args()

    raw = args.source.read_bytes() if args.source else urllib.request.urlopen(SOURCE_URL, timeout=300).read()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != SOURCE_SHA256:
        raise SystemExit(f"SHA-256 mismatch: expected {SOURCE_SHA256}, got {digest}")

    bundle = build(json.loads(raw))
    # One object per line keeps the file small and still readable in a git diff
    lines = ",\n".join(json.dumps(o, ensure_ascii=False) for o in bundle["objects"])
    OUTPUT.write_text(
        f'{{"type": "bundle", "id": "{bundle["id"]}", "objects": [\n{lines}\n]}}\n', encoding="utf-8", newline="\n"
    )
    print(f"Saved {OUTPUT} ({OUTPUT.stat().st_size / 1e6:.1f} MB, ATT&CK v{ATTACK_VERSION})")


if __name__ == "__main__":
    main()
