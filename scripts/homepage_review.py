"""Build private, unlabeled review queues offline from pinned registry snapshots."""

import argparse
import csv
import io
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

from scripts.audit_url_sources import (
    METRICS,
    ROOT,
    digest,
    group,
    parse,
    restricted_domains,
)
from scripts.registry_pool import checked_rows
from sentinelti.ml.train_candidates import PROTECTED_EXTERNAL_EVALUATIONS

HIPO = "world_universities_and_domains.json"
CISA = "current-full.csv"
PINS = {
    HIPO: "23f8b3a2763d2108628c83c60bf22fbf6fd35bb4f9f6c88558709fbba425b526",
    CISA: "5c83f37ec3ee2696b2f0cbda0c561a24e801eff1de04f494c438bcd84f72beea",
    "ror.zip": json.loads((METRICS / "source_audit_v1/ror.json").read_text())[
        "inputs_sha256"
    ][0],
}


def homepage(url):
    parsed = parse(url)
    if not parsed or "?" in url or "#" in url:
        return None
    (scheme, host, path, _, _), domain = parsed
    if (
        scheme != "http"
        or path != "/"
        or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part)
            for part in host.split(".")
        )
    ):
        return None
    return host, domain


def exclusion_domain(url):
    # A row rejected for scoring can still identify a domain to withhold.
    parsed = parse(url)
    if parsed:
        return parsed[1]
    try:
        text = url.strip().replace(chr(92), "/")
        host = urlsplit(
            text if "://" in text or text.startswith("//") else "//" + text
        ).hostname
        return group(host) if host else None
    except ValueError:
        return None


def registry(path):
    with ZipFile(path) as archive:
        (name,) = [n for n in archive.namelist() if n.endswith(".csv")]
        with io.TextIOWrapper(
            archive.open(name), encoding="utf-8-sig", newline=""
        ) as stream:
            for row in csv.DictReader(stream):
                if row["status"] == "active":
                    yield row


def collect(rows, blocked, universities, government):
    by_domain = defaultdict(list)
    for row in rows:
        url = row["links.type.website"]
        pair = homepage(url)
        if not pair:
            continue
        host, domain = pair
        if domain in blocked:
            continue
        country = row["locations.geonames_details.country_code"]
        kind = row["types"].split("; ")
        evidence = "registry_only"
        if domain in government and country == "US":
            evidence = "cisa_domain"
        elif (host, country) in universities:
            evidence = "hipo_http_host"
        by_domain[domain].append(
            {
                "url": url,
                "group": domain,
                "ror_id": row["id"],
                "country": country,
                "sector": next((k for k in kind if k != "funder"), "funder"),
                "host_type": "apex" if host == domain else "subdomain",
                "evidence": evidence,
                "review_status": "unreviewed",
            }
        )
    # Multiple organizations on a shared domain require separate adjudication.
    return [items[0] for items in by_domain.values() if len(items) == 1], sum(
        len(items) > 1 for items in by_domain.values()
    )


def partition(rows):
    queues = {"reserved": [], "review": []}
    for row in rows:
        token = digest(("homepage-v1:" + row["group"]).encode())
        target = "reserved" if int(token, 16) % 5 == 0 else "review"
        queues[target].append(row)
    return queues


def prioritize(rows):
    # Take one record per stratum per round, giving directory matches priority.
    buckets = defaultdict(list)
    for row in rows:
        buckets[
            (row["country"], row["sector"], row["host_type"], row["evidence"])
        ].append(row)
    ranked = []
    for bucket in buckets.values():
        for i, row in enumerate(
            sorted(bucket, key=lambda r: digest(r["group"].encode()))
        ):
            ranked.append(
                (
                    i,
                    row["evidence"] == "registry_only",
                    digest(row["group"].encode()),
                    row,
                )
            )
    return [item[-1] for item in sorted(ranked, key=lambda item: item[:3])]


def summary(rows):
    return dict(
        domains=len(rows),
        countries=len({r["country"] for r in rows if r["country"]}),
        **{
            k: dict(Counter(r[k] for r in rows))
            for k in ("sector", "host_type", "evidence")
        },
    )


def build(folder, output):
    if output.resolve().is_relative_to(ROOT.resolve()):
        raise ValueError("Private output must be outside this checkout")
    for filename, expected in PINS.items():
        if digest((folder / filename).read_bytes()) != expected:
            raise ValueError(f"Source mismatch: {filename}")
    blocked, missing = restricted_domains()
    if missing:
        raise ValueError("Restore both protected datasets first")
    for path, _, _ in PROTECTED_EXTERNAL_EVALUATIONS:
        with (ROOT / path).open(encoding="utf-8-sig", newline="") as f:
            blocked.update(row["group"] for row in csv.DictReader(f))
    for source, paths in [
        ("phiusiil", [folder / "phiusiil.zip"]),
        ("phreshphish", folder.glob("st-train-*.csv")),
    ]:
        for url, _ in checked_rows(source, paths):
            domain = exclusion_domain(url)
            if domain:
                blocked.add(domain)
    universities = {
        (pair[0], row["alpha_two_code"])
        for row in json.loads((folder / HIPO).read_text(encoding="utf-8"))
        for u in row["web_pages"]
        if (pair := homepage(u))
    }
    with (folder / CISA).open(encoding="utf-8-sig", newline="") as f:
        government = {r["Domain name"].lower() for r in csv.DictReader(f)}
    rows, ambiguous = collect(
        registry(folder / "ror.zip"), blocked, universities, government
    )
    queues = partition(rows)
    queues["review"] = prioritize(queues["review"])
    domains = [r["group"] for queue in queues.values() for r in queue]
    if (
        not all(queues.values())
        or len(set(domains)) != len(rows)
        or blocked.intersection(domains)
    ):
        raise ValueError("Empty or overlapping domain sets")
    report = {
        "sources": PINS,
        "shared_domains_removed": ambiguous,
        "all_candidates": summary(rows),
        "approved": 0,
        "first_500": summary(queues["review"][:500]),
    }
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    for name, queue in queues.items():
        payload = "".join(json.dumps(r, sort_keys=True) + "\n" for r in queue).encode()
        (output / f"{name}.jsonl").write_bytes(payload)
        report[name] = dict(**summary(queue), sha256=digest(payload))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(json.dumps(build(args.folder, args.output), sort_keys=True, indent=2))
