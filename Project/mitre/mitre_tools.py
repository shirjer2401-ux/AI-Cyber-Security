import json
from pathlib import Path
from typing import Dict, List, Optional

# Default path to the local STIX file inside the data directory
DEFAULT_STIX_PATH = Path(__file__).resolve().parent.parent / "data" / "enterprise-attack-mini.json"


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


def get_stix_metadata(stix_path: Path = DEFAULT_STIX_PATH) -> Dict:
    """Returns metadata about the STIX dataset version and technique count."""
    data = load_stix_data(stix_path)
    techniques = _extract_techniques(data)
    return {
        "stix_spec_version": data.get("spec_version", "unknown"),
        "bundle_id": data.get("id", "unknown"),
        "total_objects": len(data.get("objects", [])),
        "total_active_techniques": len(techniques),
    }


def search_mitre_by_keyword(keyword: str, max_results: int = 5, stix_path: Path = DEFAULT_STIX_PATH) -> List[Dict]:
    """Searches MITRE ATT&CK techniques by keyword in name or description."""
    data = load_stix_data(stix_path)
    techniques = _extract_techniques(data)
    kw = keyword.strip().lower()

    matches = []
    for tech in techniques:
        if kw in tech["name"].lower() or kw in tech["description"].lower():
            matches.append({
                "id": tech["id"],
                "name": tech["name"],
                "tactics": tech["tactics"],
                "description_snippet": tech["description"][:250] + ("..." if len(tech["description"]) > 250 else ""),
            })
        if len(matches) >= max_results:
            break
    return matches


def validate_technique_id(technique_id: str, stix_path: Path = DEFAULT_STIX_PATH) -> Dict:
    """Checks whether a technique ID (e.g., T1059) exists in the local dataset."""
    data = load_stix_data(stix_path)
    techniques = _extract_techniques(data)
    target_id = technique_id.strip().upper()

    for tech in techniques:
        if tech["id"].upper() == target_id:
            return {
                "valid": True,
                "id": tech["id"],
                "name": tech["name"],
                "tactics": tech["tactics"],
                "description_snippet": tech["description"][:300] + ("..." if len(tech["description"]) > 300 else ""),
            }
    return {
        "valid": False,
        "id": target_id,
        "error": f"Technique ID {target_id} was not found in the local dataset.",
    }


def get_tactic_techniques(tactic_name: str, max_results: int = 10, stix_path: Path = DEFAULT_STIX_PATH) -> List[Dict]:
    """Retrieves techniques belonging to a specific tactic (e.g., execution, persistence)."""
    data = load_stix_data(stix_path)
    techniques = _extract_techniques(data)
    target_tactic = tactic_name.strip().lower().replace(" ", "-")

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


def verify_quote_in_text(quote: str, original_text: str) -> bool:
    """Automatically verifies whether a quote cited by the agent appears in the original text."""
    clean_quote = " ".join(quote.strip().lower().split())
    clean_text = " ".join(original_text.strip().lower().split())
    if not clean_quote:
        return False
    return clean_quote in clean_text


if __name__ == "__main__":
    # Quick verification when running this file directly
    try:
        meta = get_stix_metadata()
        print("STIX Metadata:", json.dumps(meta, indent=2, ensure_ascii=False))
        print("\nSearch 'powershell':", json.dumps(search_mitre_by_keyword("powershell", max_results=2), indent=2, ensure_ascii=False))
    except FileNotFoundError as e:
        print(e)