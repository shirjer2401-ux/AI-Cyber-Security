"""STIX tools for the full Enterprise ATT&CK dataset, used by the analyst workflow in app/agent/app.py.

Same three tools as mitre_tools.py, extended for hundreds of techniques: ranked search, revoked IDs with
their replacement, and dataset version and coverage. mitre_tools.py is unchanged, so results that were
produced with it stay reproducible.
"""
import json
import math
import re
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional

DATA_DIR = Path(__file__).resolve().parent.parent / "data"

# Full Enterprise ATT&CK, built by scripts/build_stix_dataset.py
FULL_STIX_PATH = DATA_DIR / "enterprise-attack.json"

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
    "port scan": ["network", "service", "discovery"],
    "nmap": ["network", "service", "discovery"],
    "password spray": ["brute", "force"],
    "credential stuffing": ["brute", "force"],
    "guess": ["brute", "force"],
    "failed login": ["brute", "force"],
    "failed ssh login": ["brute", "force"],
    "phishing": ["spearphishing"],
    "download": ["ingress", "tool", "transfer"],
    "ransomware": ["encrypted", "impact"],
    "rdp": ["remote", "desktop"],
    "keylogger": ["keylogging"],
    "lsass": ["credential", "dumping"],
    "mimikatz": ["credential", "dumping", "lsass"],
    "defense evasion": ["stealth", "defense", "impairment"],
}

# ATT&CK v19 split the "Defense Evasion" tactic; models trained earlier still use the old name
_TACTIC_ALIASES = {"defense-evasion": ("stealth", "defense-impairment")}

# Simple in-memory cache so the JSON is not re-read on every tool call.
# Key: (path, modification time) -> {"techniques", "outdated", "index"}
_CACHE: Dict[tuple, Dict] = {}


def load_stix_data(stix_path: Path = FULL_STIX_PATH) -> Dict:
    """Loads the local MITRE ATT&CK STIX JSON file."""
    if not stix_path.exists():
        raise FileNotFoundError(
            f"STIX file not found at path: {stix_path}\n"
            "Run: python scripts/build_stix_dataset.py"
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


def _external_id(obj: Dict) -> Optional[str]:
    refs = obj.get("external_references", [])
    return next((r["external_id"] for r in refs if r.get("source_name") == "mitre-attack" and "external_id" in r), None)


def _extract_outdated(stix_data: Dict) -> Dict[str, Dict]:
    """Maps every revoked/deprecated technique ID to its status and, if any, its current replacement."""
    objects = stix_data.get("objects", [])
    by_stix_id = {o["id"]: o for o in objects if o.get("type") == "attack-pattern"}
    revoked_by = {
        o["source_ref"]: o["target_ref"]
        for o in objects
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by"
    }
    outdated = {}
    for obj in by_stix_id.values():
        if not (obj.get("revoked") or obj.get("x_mitre_deprecated")):
            continue
        # A replacement can itself be revoked later, so follow the chain to the current technique
        target, seen = obj, set()
        while target["id"] in revoked_by and target["id"] not in seen:
            seen.add(target["id"])
            target = by_stix_id.get(revoked_by[target["id"]], target)
        active = not (target.get("revoked") or target.get("x_mitre_deprecated"))
        outdated[_external_id(obj)] = {
            "name": obj.get("name", ""),
            "status": "revoked" if obj.get("revoked") else "deprecated",
            "replacement": {"id": _external_id(target), "name": target["name"]} if active else None,
        }
    return outdated


def _stem(word: str) -> str:
    """Very light stemming so 'scans', 'scanned' and 'scanning' match 'scan'."""
    for suffix in ("ing", "ed", "es", "s"):
        if word.endswith(suffix) and len(word) - len(suffix) >= 4:
            word = word[: -len(suffix)]
            break
    if len(word) > 4 and word[-1] == word[-2] and word[-1] not in "sl":
        word = word[:-1]
    return word[:-1] if len(word) > 4 and word.endswith("e") else word


def _tokens(text: str) -> List[str]:
    return [_stem(w) for w in re.findall(r"[a-z0-9]+", text.lower()) if w not in _STOPWORDS]


def _build_index(techniques: List[Dict]) -> Dict:
    """Pre-computes the word counts that the ranked keyword search needs."""
    docs = []
    for tech in techniques:
        counts = Counter(_tokens(tech["description"]))
        docs.append({
            "tech": tech,
            "name": set(_tokens(tech["name"])),
            "tactics": set(_tokens(" ".join(tech["tactics"]).replace("-", " "))),
            "desc": counts,
            "length": sum(counts.values()),
        })
    doc_freq = Counter(w for d in docs for w in d["name"] | d["tactics"] | set(d["desc"]))
    average = sum(d["length"] for d in docs) / len(docs) if docs else 0
    return {"docs": docs, "doc_freq": doc_freq, "average_length": average or 1}


def _load(stix_path: Path = FULL_STIX_PATH) -> Dict:
    """Returns the parsed dataset, re-reading the file only if it changed on disk."""
    key = (str(stix_path), stix_path.stat().st_mtime if stix_path.exists() else None)
    if key not in _CACHE:
        data = load_stix_data(stix_path)
        techniques = _extract_techniques(data)
        _CACHE[key] = {
            "techniques": techniques,
            "outdated": _extract_outdated(data),
            "index": _build_index(techniques),
        }
    return _CACHE[key]


def _get_techniques(stix_path: Path = FULL_STIX_PATH) -> List[Dict]:
    return _load(stix_path)["techniques"]


def get_stix_metadata(stix_path: Path = FULL_STIX_PATH) -> Dict:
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
    attack_versions = sorted({
        o["x_mitre_version"] for o in objects if o.get("type") == "attack-pattern" and o.get("x_mitre_version")
    })
    attack_release = next((o.get("x_mitre_version") for o in objects if o.get("type") == "x-mitre-collection"), None)

    return {
        "source_file": stix_path.name,
        "attack_version": attack_release or data.get("metadata", {}).get("based_on", "unknown"),
        "stix_spec_version": spec_version,
        "bundle_id": data.get("id", "unknown"),
        "latest_object_modified": modified[-1] if modified else "unknown",
        "technique_object_versions": attack_versions,
        "total_objects": len(objects),
        "total_active_techniques": len(techniques),
        "technique_ids": sorted(t["id"] for t in techniques),
        "total_outdated_techniques": len(_load(stix_path)["outdated"]),
        "coverage_note": (
            f"Complete Enterprise ATT&CK v{attack_release}, including sub-techniques."
            if attack_release else
            "Reduced 'mini' dataset: only the techniques listed in technique_ids exist here. "
            "Real ATT&CK techniques and sub-techniques that are missing must be reported as "
            "'not in local dataset', not as invalid."
        ),
    }


def _query_terms(keyword: str) -> List[str]:
    """Splits a query into search terms and adds the alias expansions."""
    kw = " ".join(keyword.lower().split())
    terms = _tokens(kw)
    for phrase, extras in _QUERY_ALIASES.items():
        if re.search(rf"\b{re.escape(phrase)}", kw):
            terms.extend(_stem(extra) for extra in extras)
    return list(dict.fromkeys(terms))


def search_mitre_by_keyword(keyword: str, max_results: int = 5, stix_path: Path = FULL_STIX_PATH) -> List[Dict]:
    """Searches MITRE ATT&CK techniques by keyword(s) in name, tactic or description.

    Results are ranked: rare words weigh more than common ones (BM25), and a match in the
    technique name weighs more than one in the tactic or the description.
    """
    terms = _query_terms(keyword)
    if not terms:
        return []

    index = _load(stix_path)["index"]
    total = len(index["docs"])
    scored = []
    for doc in index["docs"]:
        score = 0.0
        for term in terms:
            freq = index["doc_freq"].get(term, 0)
            idf = math.log(1 + (total - freq + 0.5) / (freq + 0.5))
            count = doc["desc"].get(term, 0)
            length_factor = 0.25 + 0.75 * doc["length"] / index["average_length"]
            field_score = count * 2.2 / (count + 1.2 * length_factor)
            if term in doc["name"]:
                field_score += 3
            if term in doc["tactics"]:
                field_score += 1
            score += idf * field_score
        if score > 0:
            # Among similar scores prefer names that the query covers more completely
            covered = sum(t in doc["name"] for t in terms) / max(len(doc["name"]), 1)
            scored.append((score * (1 + 0.5 * covered), doc["tech"]))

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


def validate_technique_id(technique_id: str, stix_path: Path = FULL_STIX_PATH) -> Dict:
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
    outdated = _load(stix_path)["outdated"].get(target_id)
    if outdated:
        result["status"] = outdated["status"]
        result["error"] = f"Technique ID {target_id} ({outdated['name']}) is {outdated['status']} in ATT&CK."
        if outdated["replacement"]:
            result["replacement"] = outdated["replacement"]
            result["error"] += f" Use {outdated['replacement']['id']} ({outdated['replacement']['name']}) instead."
    elif "." in target_id:
        parent_id = target_id.split(".")[0]
        parent = next((t for t in techniques if t["id"].upper() == parent_id), None)
        if parent:
            result["parent_technique_in_dataset"] = {"id": parent["id"], "name": parent["name"]}
            result["error"] = (
                f"Sub-technique {target_id} was not found in the local dataset, "
                f"but its parent technique {parent['id']} ({parent['name']}) exists."
            )
    return result


def get_tactic_techniques(tactic_name: str, max_results: int = 50, stix_path: Path = FULL_STIX_PATH) -> List[Dict]:
    """Retrieves techniques of a specific tactic (e.g., execution), parent techniques first."""
    target_tactic = tactic_name.strip().lower().replace(" ", "-").replace("_", "-")
    targets = _TACTIC_ALIASES.get(target_tactic, (target_tactic,))
    matches = [
        {"id": tech["id"], "name": tech["name"], "tactics": tech["tactics"]}
        for tech in _get_techniques(stix_path)
        if any(t.lower() in targets for t in tech["tactics"])
    ]
    matches.sort(key=lambda t: "." in t["id"])
    return matches[:max_results]


def _normalize_text(text: str) -> str:
    """Lower-cases and normalises whitespace, quotes and dashes before comparing text.

    Models often swap in typographic characters (non-breaking spaces and hyphens, curly
    quotes), which would otherwise make a correct quote look invented.
    """
    text = unicodedata.normalize("NFKC", text)
    text = re.sub("[\u200b\u200c\u200d\u2060\ufeff\u00ad]", "", text)
    text = re.sub("[\u2018\u2019]", "'", text)
    text = re.sub("[\u201c\u201d]", '"', text)
    text = re.sub("[\u2010-\u2015\u2212]", "-", text)
    text = re.sub(r"[*`]", "", text)  # Markdown emphasis added by the model
    return " ".join(text.lower().split())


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
        meta["technique_ids"] = f"{len(meta['technique_ids'])} IDs"
        print("STIX Metadata:", json.dumps(meta, indent=2, ensure_ascii=False))
        print("\nSearch 'powershell':", json.dumps(search_mitre_by_keyword("powershell", max_results=2), indent=2, ensure_ascii=False))
        print("\nSearch 'port scan':", json.dumps(search_mitre_by_keyword("port scan", max_results=2), indent=2, ensure_ascii=False))
    except FileNotFoundError as e:
        print(e)
