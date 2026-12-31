"""Input parity across the live scan entry points, without network access."""

import json
import sys
from unittest.mock import Mock

import pytest
import tldextract

from sentinelti import cli, scoring


@pytest.fixture
def dns(monkeypatch):
    resolver = Mock(return_value=None)
    monkeypatch.setattr(scoring, "resolve_hostname_to_ip", resolver)
    monkeypatch.setattr(
        tldextract,
        "extract",
        tldextract.TLDExtract(cache_dir=None, suffix_list_urls=()),
    )
    return resolver


@pytest.mark.parametrize(
    "address,host",
    [
        ("example.com", "example.com"),
        ("//example.com/a", "example.com"),
        ("example.com:8443/path?q=one%20two#part", "example.com"),
        ("EXAMPLE.com/Path?next=http://other.example", "example.com"),
        ("bücher.example/", "bücher.example"),
        ("127.0.0.1:8080/path", "127.0.0.1"),
        ("[::1]:8080/a", "::1"),
        ("localhost:3000", "localhost"),
    ],
)
def test_bare_and_explicit_use_same_scoring_inputs(address, host, dns, monkeypatch):
    full = "https://" + address.removeprefix("//")
    model = Mock(wraps=scoring.ml_score_url)
    monkeypatch.setattr(scoring, "ml_score_url", model)
    actual = scoring.enrich_score(address)
    dns.assert_called_once_with(host)
    model.assert_called_once_with(full)
    expected = scoring.enrich_score(full)
    assert actual == {**expected, "url": address}


def test_batch_cli_and_ai_use_the_same_address(
    client, auth_headers, monkeypatch, dns, capsys
):
    monkeypatch.setenv("SENTINELTI_AI_ENABLED", "true")
    monkeypatch.setenv("SENTINELTI_AI_PROVIDER", "stub")
    url = "example.com/login?ref=sample"
    response = client.post(
        "/score-urls", headers=auth_headers, json={"urls": [url, "https://" + url]}
    )
    assert response.status_code == 200
    bare, explicit = response.json()["results"]
    assert bare["url"] == url
    assert bare["score_fingerprint"] != explicit["score_fingerprint"]
    assert bare == {
        **explicit,
        "url": url,
        "score_fingerprint": bare["score_fingerprint"],
    }
    single = client.post("/score-url", headers=auth_headers, json={"url": url})
    assert single.json() == bare
    ai = client.post(
        "/ai-explain-score",
        headers=auth_headers,
        json={
            "url": url,
            "expected_fingerprint": bare["score_fingerprint"],
        },
    )
    assert ai.status_code == 200
    assert ai.json()["deterministic_explanation"] == bare["explanation"]
    monkeypatch.setattr(sys, "argv", ["sentinelti", "score-url", url, "--json"])
    cli.main()
    result = json.loads(capsys.readouterr().out)
    for key in ("url", "final_label", "risk", "prob_malicious", "explanation"):
        assert result[key] == bare[key]
    assert [call.args for call in dns.call_args_list] == [("example.com",)] * 5


@pytest.mark.parametrize(
    "address",
    [
        "http://example.com:80/path?x=a+b#end",
        "HTTPS://example.com",
        "ftp://example.com",
        "mailto:name@example.com",
        "name@example.com",
        "example.com:invalid",
        "example.com:65536",
        "a b.com",
        "file:///local.txt",
        "/relative/path",
        "///relative/path",
        "[::1]extra",
        "example.com..",
        "relative/path",
        "not a domain",
        "https://user@example.com",
    ],
)
def test_other_inputs_do_not_gain_a_scheme(address):
    assert scoring.normalize_scan_url(address) == address


def test_whitespace_and_explicit_http(dns, monkeypatch):
    model = Mock(wraps=scoring.ml_score_url)
    monkeypatch.setattr(scoring, "ml_score_url", model)
    for address in (" example.com ", "http://example.com"):
        assert scoring.enrich_score(address)["url"] == address.strip()
    assert [call.args for call in model.call_args_list] == [
        ("https://example.com",),
        ("http://example.com",),
    ]
