"""Evidence-based MITRE ATT&CK mapping for RansomGuard."""

TECHNIQUES = [
    {
        "technique_id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "url": "https://attack.mitre.org/techniques/T1486/",
        "description": (
            "Adversaries may encrypt data to interrupt availability. "
            "RansomGuard associates this technique with combinations of "
            "rapid file modifications, mass renames, and high-entropy files."
        ),
        "confidence": "behavioral",
        "signals": {
            "rapid_modification",
            "burst_modification",
            "mass_rename",
            "high_entropy",
            "entropy_cluster",
            "extension_change",
        },
        "limitations": (
            "These signals are behavioral indicators, not proof of encryption "
            "or malicious intent. Legitimate bulk file operations can produce "
            "similar activity."
        ),
    }
]


def map_signals(signal_names):
    """Return ATT&CK techniques supported by the supplied signal names."""
    observed = set(signal_names or [])
    results = []

    for technique in TECHNIQUES:
        matched = sorted(observed.intersection(technique["signals"]))
        if matched:
            results.append({
                "technique_id": technique["technique_id"],
                "name": technique["name"],
                "tactic": technique["tactic"],
                "url": technique["url"],
                "confidence": technique["confidence"],
                "matched_signals": matched,
                "match_count": len(matched),
                "limitations": technique["limitations"],
            })

    return results


def get_techniques():
    """Return the curated technique catalog without internal set values."""
    return [
        {
            key: value
            for key, value in technique.items()
            if key != "signals"
        }
        | {"supported_signals": sorted(technique["signals"])}
        for technique in TECHNIQUES
    ]
