import pytest

from scripts import homepage_review as review


def record(url, country="US"):
    return {
        "links.type.website": url,
        "locations.geonames_details.country_code": country,
        "types": "funder; education",
        "id": "https://ror.org/example",
    }


@pytest.mark.parametrize(
    "address",
    [
        "https://example.org",
        "example.org",
        "http://example.org/login",
        "http://example.org/?",
        "http://example.org/#",
        "http://user@example.org",
        "http://127.0.0.1",
        "http://example.org:8080",
        "http://bad_host.org",
    ],
)
def test_requires_observed_http_root(address):
    assert review.homepage(address) is None


def test_domain_exclusions_and_multiple_organizations():
    rows = [
        record("http://www.example.com"),
        record("http://example.org/"),
        record("http://two.example.org"),
        record("http://example.net"),
    ]
    result, removed = review.collect(rows, {"example.com"}, set(), set())
    assert removed == 1
    assert [r["url"] for r in result] == ["http://example.net"]


def test_directory_matches_are_not_labels():
    rows = [
        record("http://www.example.org/"),
        record("http://example.gov"),
        record("http://example.com", "CA"),
    ]
    result, _ = review.collect(
        rows, set(), {("www.example.org", "US"), ("example.com", "US")}, {"example.gov"}
    )
    assert [r["evidence"] for r in result] == [
        "hipo_http_host",
        "cisa_domain",
        "registry_only",
    ]
    assert all(r["review_status"] == "unreviewed" and "label" not in r for r in result)


def test_partition_is_stable_and_first_pass_spreads_review():
    rows = [
        {
            "group": str(n),
            "country": "US" if n else "CA",
            "host_type": "apex",
            "sector": "education",
            "evidence": "registry_only",
        }
        for n in range(200)
    ]
    queues = review.partition(rows)
    reserved = {r["group"] for r in queues["reserved"]}
    assert reserved and queues["review"]
    assert reserved.isdisjoint(r["group"] for r in queues["review"])
    assert reserved == {r["group"] for r in review.partition(rows[::-1])["reserved"]}
    ordered = review.prioritize(rows)
    assert ordered == review.prioritize(rows[::-1])
    assert {r["country"] for r in ordered[:2]} == {"US", "CA"}


def test_refuses_output_under_checkout(tmp_path):
    with pytest.raises(ValueError, match="outside"):
        review.build(tmp_path, review.ROOT / "private-review")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.org:99999/login",
        "www.example.org/path",
        "//example.org",
        "http://user@example.org/",
    ],
)
def test_unsupported_urls_still_exclude_domains(url):
    assert review.exclusion_domain(url) == "example.org"


def test_incomplete_exclusions_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(review, "PINS", {})
    monkeypatch.setattr(review, "restricted_domains", lambda: (set(), ["missing.csv"]))
    with pytest.raises(ValueError, match="Restore both"):
        review.build(tmp_path, tmp_path / "new")
    assert not (tmp_path / "new").exists()
