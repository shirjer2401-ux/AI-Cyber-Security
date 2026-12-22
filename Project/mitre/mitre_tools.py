import json
import re
from pathlib import Path
from typing import Dict, List, Optional

# Default path to the local STIX file inside the data directory
DEFAULT_STIX_PATH = Path(__file__).resolve().parent.parent / "data" / "enterprise-attack-mini.json"

# Matches ATT&CK technique / sub-technique IDs such as T1059 or T1059.001
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(\.\d{3})?$")

# Words that carry no search value when a multi-word query is split into tokens
_STOPWORDS = {
    "a", "an", "the", "of", "to", "and", "or", "in", "on", "for", "with", "by",
    "via", "using", "use", "is", "are", "was", "were", "against", "from", "into",
}

# Small, explicit vocabulary bridge between how CTI reports talk and how the
# ATT&CK descriptions are worded. Keys are lower-case phrases that may appear in a
# query; values are extra terms that are searched in addition to the query.
# This is a lexical helper only: results still come from the local STIX file.
_QUERY_ALIASES = {
    "port scan": ["service discovery", "network service"],
    "scan": ["service discovery"],
    "scanning": ["service discovery"],
    "nmap": ["service discovery"],
    "password guessing": ["brute force"],
    "password spraying": ["brute force"],
    "credential stuffing": ["brute force"],
    "guess": ["brute force"],
    "guessing": ["brute force"],
    "failed login": ["brute force"],
    "failed logins": ["brute force"],
}

# Simple in-memory cache so the JSON is not re-read on every tool call.
# Key: (path, modification time) -> list of techniques
_CACHE: Dict[tuple, List[Dict]] = {}


def load_stix_data(stix_path: Path = DEFAULT_STIX_PATH) -> Dict:
    """Loads the local MITRE ATT&CK STIX JSON file."""
    if not stix_path.exists():
        raise FileNotFoundError(
            f"STIX file not found at path: {stix_path}\n"
            "Make sure you copied enterprise-attack-mini.json into the data/ directory."
        )
    with open(stix_path, "r", encoding="utf-8") as f:
        return json.load(f)


def _extract_techniques(stix_data: Dict) -> List[Dict]:
    """Extracts the list of active techniques (attack-pattern) from the STIX bundle."""
    techniques = []
    for obj in stix_data.get("objects", []):
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        ext_refs = obj.get("external_references", [])
        mitre_id = None
        for ref in ext_refs:
            if ref.get("source_name") == "mitre-attack" and "external_id" in ref:
                mitre_id = ref["external_id"]
                break

        if not mitre_id:
            continue

        tactics = [
            phase.get("phase_name")
            for phase in obj.get("kill_chain_phases", [])
            if phase.get("kill_chain_name") == "mitre-attack"
        ]

        techniques.append({
            "id": mitre_id,
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "tactics": tactics,
        })
    return techniques


def _get_techniques(stix_path: Path = DEFAULT_STIX_PATH) -> List[Dict]:
    """Returns the active techniques, re-reading the file only if it changed on disk."""
    key = (str(stix_path), stix_path.stat().st_mtime if stix_path.exists() else None)
    if key not in _CACHE:
        _CACHE.clear()
        _CACHE[key] = _extract_techniques(load_stix_data(stix_path))
    return _CACHE[key]


def get_stix_metadata(stix_path: Path = DEFAULT_STIX_PATH) -> Dict:
    """Returns metadata about the STIX dataset version, coverage and technique count.

    The bundle itself may not carry a spec_version, so it is also taken from the
    first object that declares one (STIX 2.1 puts it on each object).
    """
    data = load_stix_data(stix_path)
    techniques = _extract_techniques(data)
    objects = data.get("objects", [])

    spec_version = data.get("spec_version")
    if not spec_version:
        spec_version = next((o["spec_version"] for o in objects if o.get("spec_version")), "unknown")

    modified = sorted(o["modified"] for o in objects if o.get("modified"))
    attack_versions = sorted({o["x_mitre_version"] for o in objects if o.get("x_mitre_version")})

    return {
        "source_file": stix_path.name,
        "stix_spec_version": spec_version,
        "bundle_id": data.get("id", "unknown"),
        "latest_object_modified": modified[-1] if modified else "unknown",
        "technique_object_versions": attack_versions,
        "total_objects": len(objects),
        "total_active_techniques": len(techniques),
        "technique_ids": sorted(t["id"] for t in techniques),
        "coverage_note": (
            "Reduced 'mini' dataset: only the techniques listed in technique_ids exist here. "
            "Real ATT&CK techniques and sub-techniques that are missing must be reported as "
            "'not in local dataset', not as invalid."
        ),
    }


def _query_terms(keyword: str) -> List[str]:
    """Splits a query into search terms (words plus alias expansions)."""
    kw = " ".join(keyword.lower().split())
    terms = [w for w in re.findall(r"[a-z0-9]+", kw) if w not in _STOPWORDS]
    for phrase, extras in _QUERY_ALIASES.items():
        if phrase in kw:
            terms.extend(extras)
    # keep order, drop duplicates
    return list(dict.fromkeys(terms))


def search_mitre_by_keyword(keyword: str, max_results: int = 5, stix_path: Path = DEFAULT_STIX_PATH) -> List[Dict]:
    """Searches MITRE ATT&CK techniques by keyword(s) in name, tactic or description.

    A multi-word query is split into terms; a technique matches if any term appears,
    and results are ranked (name matches > tactic matches > description matches).
    """
    techniques = _get_techniques(stix_path)
    terms = _query_terms(keyword)
    if not terms:
        return []

    scored = []
    for tech in techniques:
        name = tech["name"].lower()
        desc = tech["description"].lower()
        tactics = " ".join(tech["tactics"]).lower().replace("-", " ")
        score = 0
        for term in terms:
            if term in name:
                score += 3
            if term in tactics:
                score += 2
            if term in desc:
                score += 1
        if score:
            scored.append((score, tech))

    scored.sort(key=lambda s: (-s[0], s[1]["id"]))
    results = []
    for _, tech in scored[:max_results]:
        results.append({
            "id": tech["id"],
            "name": tech["name"],
            "tactics": tech["tactics"],
            "description_snippet": tech["description"][:250] + ("..." if len(tech["description"]) > 250 else ""),
        })
    return results


def validate_technique_id(technique_id: str, stix_path: Path = DEFAULT_STIX_PATH) -> Dict:
    """Checks whether a technique ID (e.g., T1059 or T1059.001) exists in the local dataset.

    Sub-techniques are validated strictly: if only the parent technique exists locally,
    the result is still valid=False, but it reports the parent so the agent can say so.
    """
    techniques = _get_techniques(stix_path)
    target_id = technique_id.strip().upper()

    if not _TECHNIQUE_ID_RE.match(target_id):
        return {
            "valid": False,
            "id": target_id,
            "error": f"'{technique_id}' is not a valid ATT&CK ID format (expected Txxxx or Txxxx.xxx).",
        }

    for tech in techniques:
        if tech["id"].upper() == target_id:
            return {
                "valid": True,
                "id": tech["id"],
                "name": tech["name"],
                "tactics": tech["tactics"],
                "description_snippet": tech["description"][:300] + ("..." if len(tech["description"]) > 300 else ""),
            }

    result = {
        "valid": False,
        "id": target_id,
        "error": f"Technique ID {target_id} was not found in the local dataset.",
    }
    if "." in target_id:
        parent_id = target_id.split(".")[0]
        parent = next((t for t in techniques if t["id"].upper() == parent_id), None)
        if parent:
            result["parent_technique_in_dataset"] = {"id": parent["id"], "name": parent["name"]}
            result["error"] = (
                f"Sub-technique {target_id} was not found in the local dataset, "
                f"but its parent technique {parent['id']} ({parent['name']}) exists."
            )
    return result


def get_tactic_techniques(tactic_name: str, max_results: int = 10, stix_path: Path = DEFAULT_STIX_PATH) -> List[Dict]:
    """Retrieves techniques belonging to a specific tactic (e.g., execution, persistence)."""
    techniques = _get_techniques(stix_path)
    target_tactic = tactic_name.strip().lower().replace(" ", "-").replace("_", "-")

    matches = []
    for tech in techniques:
        if target_tactic in [t.lower() for t in tech["tactics"]]:
            matches.append({
                "id": tech["id"],
                "name": tech["name"],
                "tactics": tech["tactics"],
            })
        if len(matches) >= max_results:
            break
    return matches


def _normalize_text(text: str) -> str:
    """Lower-cases and normalises whitespace, quotes and dashes before comparing text."""
    text = (
        text.replace("\u2018", "'").replace("\u2019", "'")
        .replace("\u201c", '"').replace("\u201d", '"')
        .replace("\u2013", "-").replace("\u2014", "-")
    )
    return " ".join(text.strip().lower().split())


def verify_quote_in_text(quote: str, original_text: str) -> bool:
    """Automatically verifies whether a quote cited by the agent appears in the original text."""
    clean_quote = _normalize_text(quote)
    clean_text = _normalize_text(original_text)
    if not clean_quote:
        return False
    return clean_quote in clean_text


# Quoted strings of at least 15 characters (shorter ones are labels, not evidence)
_QUOTE_RE = re.compile(r'["\u201c]([^"\u201d\n]{15,}?)["\u201d]')


def check_report_quotes(report: str, original_text: str) -> List[Dict]:
    """Checks every long quoted string in the agent's report against the original CTI text.

    A quote that uses an ellipsis ("part one ... part two") is checked fragment by fragment.
    Returns one entry per quote: {"quote": str, "found": bool}.
    """
    results = []
    for quote in _QUOTE_RE.findall(report):
        if quote.strip().isupper():
            continue  # status labels such as "NOT IN LOCAL DATASET", not evidence quotes
        fragments = [f for f in re.split(r"\.{3}|\u2026", quote) if len(f.strip()) >= 8]
        found = bool(fragments) and all(verify_quote_in_text(f, original_text) for f in fragments)
        results.append({"quote": quote.strip(), "found": found})
    return results


if __name__ == "__main__":
    # Quick verification when running this file directly
    try:
        meta = get_stix_metadata()
        print("STIX Metadata:", json.dumps(meta, indent=2, ensure_ascii=False))
        print("\nSearch 'powershell':", json.dumps(search_mitre_by_keyword("powershell", max_results=2), indent=2, ensure_ascii=False))
        print("\nSearch 'port scan':", json.dumps(search_mitre_by_keyword("port scan", max_results=2), indent=2, ensure_ascii=False))
    except FileNotFoundError as e:
        print(e)
