"""Small offline checks for the historical replay, independent of large artifacts."""

import socket

import numpy as np
import pytest
import tldextract

from scripts import replay_holdout as replay
from sentinelti.ml.dataset import build_real_dataset, load_real_rows


def test_baseline_accepts_line_endings_only():
    expected = replay.digest(b"a,b\r\n0,1\r\n")
    assert (
        replay.dataset_identity(b"a,b\n0,1\n", expected)["baseline_sha256"] == expected
    )
    with pytest.raises(ValueError, match="Training CSV"):
        replay.dataset_identity(b"a,b\n0,0\n", expected)


def test_training_and_replay_share_filters_and_order(tmp_path):
    path = tmp_path / "rows.csv"
    path.write_text(
        "url,label\nhttps://a.example,0\nhttp://[broken,1\n"
        "https://ignored.example,2\nhttps://b.example,1\n"
    )
    urls, labels = load_real_rows(path)
    assert urls == ["https://a.example", "https://b.example"]
    X, y, names = build_real_dataset(path)
    np.testing.assert_array_equal(labels, y)
    np.testing.assert_array_equal(X, replay.feature_matrix(urls, names))
    with pytest.raises(ValueError, match="Feature order"):
        replay.feature_matrix(urls, names[::-1])


def test_offline_verdicts_do_not_use_network(monkeypatch):
    def fail(*args, **kwargs):
        pytest.fail("Unexpected network activity")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket.socket, "connect", fail)
    monkeypatch.setattr(replay.scoring, "lookup_ip_reputation", fail)
    suffixes = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
    urls = ["https://example.com", "https://example.com"]
    labels = replay.offline_verdicts(urls, [0.01, 0.9], 0.75, suffixes)
    assert labels.tolist() == ["benign", "suspicious"]


def test_warning_and_malicious_counts_are_distinct():
    summary = replay.summarize(
        np.array([0, 0, 1, 1]),
        np.array([False, False, True, False]),
        np.array(["benign", "suspicious", "suspicious", "malicious"]),
        np.array(["a", "a", "b", "c"]),
    )
    assert summary["distinct_domains_by_label"] == {"benign": 1, "malicious": 2}
    assert summary["coverage"] == "insufficient evidence"
    assert summary["model"]["fn"] == 1
    assert summary["final_warning"]["fp"] == 1
    assert summary["final_warning"]["recall"] == 1
    assert summary["final_malicious"]["recall"] == 0.5
    assert summary["final_malicious"]["recall_95"] is None


def test_uncovered_groups_do_not_claim_zero_error():
    empty = np.array([], dtype=int)
    summary = replay.summarize(
        empty, empty, np.array([], dtype=str), np.array([], dtype=str)
    )
    assert summary["rows"] == 0
    assert summary["model"]["recall"] is None
    assert summary["final_warning"]["false_positive_rate"] is None


def test_interval_resamples_domains_deterministically():
    domains = np.repeat(np.arange(100).astype(str), 2)
    indicators = np.repeat(np.arange(100) < 50, 2)
    interval = replay.domain_interval(domains, indicators)
    assert interval == replay.domain_interval(domains, indicators)
    assert interval[0] < 0.5 < interval[1]
    assert replay.domain_interval(domains[:-3], indicators[:-3]) is None
    domains[0] = ""
    assert replay.domain_interval(domains, indicators) is None
