import json

import pytest

from scripts import registry_pool


def test_registry_screen_is_aggregate_and_conservative():
    registry = [
        ("http://first.example.org", "unlabeled"),
        ("http://other.example.org/", "unlabeled"),
        ("http://example.com", "unlabeled"),
        ("http://example.net/", "unlabeled"),
        ("http://ignored.org/path", "unlabeled"),
        ("https://ignored.com/", "unlabeled"),
        ("http://ignored.net/?a=1", "unlabeled"),
    ]
    sources = {
        "a": [("https://auth.example.org/login", "phishing")],
        "b": [("http://example.org/other", "benign")],
    }
    report = registry_pool.count_pool(
        registry, sources, {"example.com"}, ["missing.csv"]
    )
    assert report["http_root_domains_after_project_exclusions"] == 2
    assert report["overlap_by_source"] == {"a": 1, "b": 1}
    assert report["distinct_overlapping_domains"] == 1
    assert report["remaining_domains_before_review"] == 1
    assert report["missing_protected_inputs"] == ["missing.csv"]
    assert "example." not in json.dumps(report)


def test_refuse_partial_or_changed_inputs(tmp_path):
    with pytest.raises(ValueError, match="inputs differ"):
        list(registry_pool.checked_rows("phreshphish", []))
    changed = tmp_path / "changed.zip"
    changed.write_bytes(b"changed")
    with pytest.raises(ValueError, match="inputs differ"):
        list(registry_pool.checked_rows("ror", [changed]))
