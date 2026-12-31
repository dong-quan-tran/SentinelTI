"""Regression limits for the shipped model, not an independent accuracy estimate."""

import csv
from pathlib import Path
from unittest.mock import Mock

import pytest
import tldextract

from sentinelti import scoring
from sentinelti.reputation import IPReputationResult

pytestmark = pytest.mark.integration
MANUAL = Path(__file__).resolve().parents[1] / "data" / "manual_eval_urls.csv"
SEVERITY = {"benign": 0, "suspicious": 1, "malicious": 2}


@pytest.fixture
def offline(monkeypatch):
    dns = Mock(return_value=None)
    reputation = Mock(return_value=IPReputationResult("unknown", "fixture"))
    monkeypatch.setattr(scoring, "resolve_hostname_to_ip", dns)
    monkeypatch.setattr(scoring, "lookup_ip_reputation", reputation)
    monkeypatch.setattr(
        tldextract,
        "extract",
        tldextract.TLDExtract(cache_dir=None, suffix_list_urls=()),
    )
    return dns, reputation


def test_manual_model_and_verdict_limits(offline):
    # Leave ambiguous examples out. Keep improvements in one class from
    # compensating for lost detections or additional false alarms in another.
    groups = {"benign": [], "malicious": []}
    with MANUAL.open(encoding="utf-8-sig", newline="") as stream:
        for row in csv.DictReader(stream):
            if row["label"] in groups:
                groups[row["label"]].append(scoring.enrich_score(row["url"]))

    benign, malicious = groups["benign"], groups["malicious"]
    assert (len(benign), len(malicious)) == (47, 60)
    assert sum(r["label"] == 1 for r in benign) <= 36
    assert all(r["label"] == 1 for r in malicious)
    assert sum(r["final_label"] != "benign" for r in benign) <= 36
    assert sum(r["final_label"] == "malicious" for r in benign) <= 6
    assert all(r["final_label"] in {"suspicious", "malicious"} for r in malicious)
    assert sum(r["final_label"] == "malicious" for r in malicious) >= 58
    offline[1].assert_not_called()


@pytest.mark.parametrize(
    "address,ceiling",
    [
        ("www.wikipedia.org", "benign"),
        ("example.com", "suspicious"),
        ("example.com/", "benign"),
        ("www.paypal.com/signin", "benign"),
        ("www.amazon.com/ap/signin", "benign"),
        ("accounts.google.com/ServiceLogin", "suspicious"),
        ("login.microsoftonline.com", "suspicious"),
        ("www.netflix.com/login", "suspicious"),
        ("example.com/?next=%2Fdocs", "suspicious"),
        ("docs.python.org/3/library/urllib.parse.html", "suspicious"),
    ],
)
def test_benign_controls_allow_fewer_warnings(offline, address, ceiling):
    dns, _ = offline
    dns.return_value = "8.8.8.8"
    bare = scoring.enrich_score(address)
    full = scoring.enrich_score("https://" + address)
    assert bare == {**full, "url": address}
    assert SEVERITY[bare["final_label"]] <= SEVERITY[ceiling]


@pytest.mark.parametrize(
    "ip,reputation,expected",
    [
        (None, "unknown", "benign"),
        ("8.8.8.8", "unknown", "benign"),
        ("8.8.8.8", "suspicious", "suspicious"),
        ("127.0.0.1", "unknown", "suspicious"),
    ],
)
def test_reputation_and_dns_on_sign_in(offline, ip, reputation, expected):
    dns, lookup = offline
    dns.return_value = ip
    lookup.return_value = IPReputationResult(reputation, "fixture")
    result = scoring.enrich_score("www.paypal.com/signin")
    dns.assert_called_once_with("www.paypal.com")
    if ip:
        lookup.assert_called_once()
        assert lookup.call_args.args == (ip,)
    else:
        lookup.assert_not_called()
    assert result["infrastructure"]["reputation"] == reputation
    assert result["final_label"] == expected


def test_redirect_does_not_resolve_the_embedded_destination(offline):
    dns, _ = offline
    address = "example.com/redirect?url=https%3A%2F%2Fexample.org%2F"
    result = scoring.enrich_score(address)
    dns.assert_called_once_with("example.com")
    assert any("nested URL" in reason for reason in result["heuristic"]["reasons"])
    assert result["infrastructure"]["dns_resolution"] == "failed"
