from typing import Iterable, Optional

import pytest

from sentinelti import resolution, scoring
from sentinelti.scoring import enrich_score
from sentinelti.heuristics import analyze_url
from sentinelti.reputation import IPReputationResult, ExternalIPReputationProvider


@pytest.fixture(autouse=True)
def prevent_external_dns_lookups(monkeypatch):
    monkeypatch.setattr(scoring, "resolve_hostname_to_ip", lambda host: None)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _reasons_text(result: dict) -> str:
    return " ".join(result.get("reasons", []))


def _has_reason(snippet: str, reasons: Iterable[str]) -> bool:
    return any(snippet in r for r in reasons)

# ---------------------------------------------------------------------------
# Enriched scoring shape / infra metadata
# ---------------------------------------------------------------------------


def test_enrich_score_has_expected_keys(fake_ml_score) -> None:
    fake_ml_score(prob=0.08, label=0)

    result = enrich_score("http://example.com")

    assert "url" in result
    assert "label" in result
    assert "prob_malicious" in result


def test_enrich_score_includes_infrastructure_metadata(monkeypatch) -> None:
    def fake_ml_score_url(url: str) -> dict:
        return {
            "url": url,
            "label": 0,
            "prob_malicious": 0.05,
        }

    monkeypatch.setattr(scoring, "ml_score_url", fake_ml_score_url)

    result = enrich_score("http://example.com")
    infra = result["infrastructure"]

    for key in [
        "ip",
        "ip_class",
        "is_internal",
        "tld",
        "asn",
        "provider",
        "reputation",
        "infra_flag",
    ]:
        assert key in infra

    if infra["ip_class"] is not None:
        assert infra["ip_class"] in {"loopback", "private", "reserved", "public"}

    assert infra["reputation"] in {"unknown", "suspicious"}
    assert infra["infra_flag"] in {"normal", "internal", "suspicious_infra"}
    assert infra["dns_resolution"] == "failed"
    assert any("DNS enrichment was unavailable" in reason for reason in result["reasons"])


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com/login",
        "http://192.168.0.1/login",
        "http://93.184.216.34/login",
    ],
)
def test_infrastructure_metadata_present_for_domains_and_ips(url: str, monkeypatch) -> None:
    def fake_ml_score_url(u: str) -> dict:
        return {
            "url": u,
            "label": 0,
            "prob_malicious": 0.10,
        }

    monkeypatch.setattr(scoring, "ml_score_url", fake_ml_score_url)

    result = enrich_score(url)
    infra = result["infrastructure"]

    for key in ["ip", "ip_class", "is_internal", "tld", "asn", "provider", "reputation"]:
        assert key in infra

@pytest.mark.parametrize(
    "ip, label, risk, evidence",
    [
        (None, "benign", "low", "couldn’t check DNS"),
        ("8.8.8.8", "benign", "low", "reputation is unknown"),
        ("10.1.2.3", "suspicious", "medium", "private or loopback"),
        ("127.0.0.1", "suspicious", "medium", "private or loopback"),
        ("203.0.113.66", "suspicious", "medium", "local warning list"),
    ],
)
def test_infrastructure_policy(monkeypatch, fake_ml_score, ip, label, risk, evidence):
    fake_ml_score(prob=0.02, label=0)
    monkeypatch.setattr(scoring, "resolve_hostname_to_ip", lambda host: ip)
    result = enrich_score("https://google.com")
    for output in (result, result["explanation"]):
        assert (output["final_label"], output["risk"]) == (label, risk)
    assert evidence in result["explanation"]["why_flagged"]
    assert result["prob_malicious"] == 0.02


def test_infrastructure_warning_never_downgrades(monkeypatch, fake_ml_score):
    fake_ml_score(prob=0.98, label=1)
    monkeypatch.setattr(scoring, "resolve_hostname_to_ip", lambda host: "203.0.113.66")
    heuristic = analyze_url("https://example.com")
    heuristic.score = 4.0
    monkeypatch.setattr(scoring, "analyze_url", lambda url: heuristic)
    result = enrich_score("https://example.com")
    assert (result["final_label"], result["risk"]) == ("malicious", "high")
    assert result["explanation"]["user_action"].startswith("Do not open")
