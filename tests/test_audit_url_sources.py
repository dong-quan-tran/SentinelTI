"""Inert fixtures for source audits. Never contact a sampled URL."""

import json
from zipfile import ZipFile

import pytest

from scripts import audit_url_sources as sources


def test_uci_label_direction_and_registry_exclusions(tmp_path):
    with ZipFile(tmp_path / "uci.zip", "w") as z:
        z.writestr(
            "sample.csv", "URL,label\nhttps://a.example.com,1\nhttp://b.example.org,0\n"
        )
    assert list(sources.source_rows(tmp_path / "uci.zip", "phiusiil")) == [
        ("https://a.example.com", "benign"),
        ("http://b.example.org", "phishing"),
    ]
    with ZipFile(tmp_path / "ror.zip", "w") as z:
        z.writestr(
            "sample.csv",
            "status,links.type.website\nactive,http://a.example.com\ninactive,http://example.net\nactive,\n",
        )
    rows = list(sources.source_rows(tmp_path / "ror.zip", "ror"))
    assert rows == [("http://a.example.com", "unlabeled")]
    report, selection = sources.audit(rows, set())
    assert report["coverage"]["http/unlabeled"]["plain_root_domains"] == 1
    assert selection == []
    assert sources.compare(selection) == {}


def test_phreshphish_labels_are_explicit(tmp_path):
    csv = tmp_path / "part.csv"
    csv.write_text("url,label\nhttps://example.com,phish\nhttp://example.org,benign\n")
    assert list(sources.source_rows(csv, "phreshphish")) == [
        ("https://example.com", "phishing"),
        ("http://example.org", "benign"),
    ]
    csv.write_text("url,label\nhttps://example.com,unknown\n")
    with pytest.raises(KeyError):
        list(sources.source_rows(csv, "phreshphish"))


def test_conflicts_and_overlaps_never_reach_comparison():
    report, selected = sources.audit(
        [
            ("https://EXAMPLE.com:443", "phishing"),
            ("https://example.com/", "benign"),
            ("https://a.example.org/path", "benign"),
            ("http://example.net/private?token=hidden", "benign"),
        ],
        {"example.org"},
    )
    assert report["conflicting_keys_removed"] == 1
    assert report["excluded_rows"]["previous_domain"] == 1
    assert len(selected) == 1
    assert selected[0][2] == "example.net"
    assert "hidden" not in json.dumps(report)


@pytest.mark.parametrize(
    "url",
    [
        "example.com",
        "http://localhost",
        "https://192.0.2.1",
        "https://user@example.com",
        "https://example.com:99",
        "http://[broken",
        "http://bad host.com",
    ],
)
def test_unsupported_inputs_excluded(url):
    assert sources.parse(url) is None


def test_reproducible_private_suffix_grouping_and_domain_cap(monkeypatch):
    rows = [
        ("http://one.github.io/a", "benign"),
        ("http://one.github.io/b", "benign"),
        ("http://two.github.io", "benign"),
        ("https://two.github.io", "phishing"),
    ]
    report, selected = sources.audit(rows, set())
    assert report["coverage"]["http/benign"]["eligible_domains"] == 2
    assert len(selected) == 3
    assert sources.audit(reversed(rows), set()) == (report, selected)
    monkeypatch.setattr(sources, "CAP", 1)
    assert len(sources.audit(rows, set())[1]) == 2


def test_invalid_protected_set_blocks_diagnostics(tmp_path, monkeypatch):
    path = tmp_path / "archive.csv"
    path.write_text("url\nhttps://example.com\n")
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"expected":"wrong"}')
    monkeypatch.setattr(
        sources, "PROTECTED_EXTERNAL_EVALUATIONS", [(path, manifest, "expected")]
    )
    with pytest.raises(ValueError, match="fingerprint"):
        sources.restricted_domains()


def test_equivalent_spellings_do_not_depend_on_input_order():
    rows = [
        ("https://EXAMPLE.org:443", "benign"),
        ("https://example.org/", "benign"),
    ]
    assert sources.audit(rows, set()) == sources.audit(reversed(rows), set())


def test_comparison_rejects_wrong_artifact_before_loading(tmp_path, monkeypatch):
    monkeypatch.setattr(sources, "ROOT", tmp_path)
    model_dir = tmp_path / "sentinelti" / "models"
    model_dir.mkdir(parents=True)
    (model_dir / "url_classifier_xgb.joblib").write_bytes(b"other artifact")
    with pytest.raises(ValueError, match="Unexpected xgb artifact"):
        sources.compare([("https", "benign", "example.org", "https://example.org/")])
