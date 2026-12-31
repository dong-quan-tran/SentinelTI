"""Compare application entry points under the same offline scoring conditions."""

import json
import sys

import pytest
import tldextract

from sentinelti import cli, scoring


@pytest.mark.parametrize(
    "probability,ip,query,expected",
    [
        (0.02, None, "", "benign"),
        (0.02, "127.0.0.1", "", "suspicious"),
        (0.96, None, "", "suspicious"),
        (0.96, None, "&user=&password=", "malicious"),
    ],
)
def test_cli_and_api_agree(
    client,
    auth_headers,
    monkeypatch,
    fake_ml_score,
    capsys,
    probability,
    ip,
    query,
    expected,
):
    url = "https://example.com/?ref=private-example" + query
    fake_ml_score(prob=probability, label=int(probability >= 0.75))
    monkeypatch.setattr(scoring, "resolve_hostname_to_ip", lambda host: ip)
    monkeypatch.setattr(
        tldextract,
        "extract",
        tldextract.TLDExtract(cache_dir=None, suffix_list_urls=()),
    )
    response = client.post("/score-url", headers=auth_headers, json={"url": url})
    assert response.status_code == 200
    result = response.json()
    assert result["final_label"] == expected

    monkeypatch.setattr(sys, "argv", ["sentinelti", "score-url", url, "--json"])
    cli.main()
    machine = json.loads(capsys.readouterr().out)
    for key in ("url", "final_label", "risk", "explanation", "reasons"):
        assert machine[key] == result[key]

    monkeypatch.setattr(sys, "argv", ["sentinelti", "score-url", url])
    cli.main()
    display = capsys.readouterr().out
    assert "private-example" not in display
    assert f"example.com — {expected} ({result['risk']} risk)" in display
    assert result["explanation"]["user_action"] in display
    assert result["explanation"]["why_flagged"] in display
