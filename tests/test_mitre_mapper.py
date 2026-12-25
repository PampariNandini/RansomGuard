from app.detectors.mitre_mapper import get_techniques, map_signals


def test_ransomware_file_activity_maps_to_t1486():
    result = map_signals([
        "high_entropy",
        "burst_modification",
        "mass_rename",
    ])
    assert len(result) == 1
    assert result[0]["technique_id"] == "T1486"
    assert result[0]["tactic"] == "Impact"
    assert result[0]["match_count"] == 3


def test_unrelated_signal_does_not_create_mapping():
    assert map_signals(["cpu_spike", "unknown_process"]) == []


def test_empty_signals_return_no_mapping():
    assert map_signals([]) == []


def test_catalog_exposes_supported_signals():
    techniques = get_techniques()
    assert techniques[0]["technique_id"] == "T1486"
    assert "high_entropy" in techniques[0]["supported_signals"]
    assert "signals" not in techniques[0]
