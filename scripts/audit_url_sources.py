"""Offline coverage and source-label diagnostics. No training, visits or URL export."""

import argparse
import csv
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import ZipFile

import joblib
import numpy as np
import pandas as pd
import tldextract

from scripts.replay_holdout import (
    ROOT,
    digest,
    feature_matrix,
    offline_verdicts,
    summarize,
)
from sentinelti.ml.train_candidates import (
    DIAGNOSTIC_DOMAINS,
    PROTECTED_EXTERNAL_EVALUATIONS,
)

METRICS = ROOT / "docs/model_metrics"
CAP = 5000
SUFFIXES = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)
MODEL_HASHES = {
    "xgb": "9783b5dcbb6ac748ebcebf4a176058012acaf4052318181d857d6abe95320379",
    "logreg": "cb8236fa70333794047ebd66b0861d53b989d3913c0f054074627901bc007594",
    "lgbm": "4263d97ffc71c9216af193aa49e1a325c391147f561da9a4f7f4df3ac0dd5001",
}


def group(host):
    return SUFFIXES(
        host.rstrip(".").lower().encode("idna").decode()
    ).top_domain_under_public_suffix


def restricted_domains():
    blocked = set(DIAGNOSTIC_DOMAINS)
    missing = []
    paths = [ROOT / "data/urldata.csv", ROOT / "data/manual_eval_urls.csv"]
    for csv_path, manifest, field in PROTECTED_EXTERNAL_EVALUATIONS:
        path = ROOT / csv_path
        if not path.exists():
            missing.append(csv_path)
            continue
        if (
            digest(path.read_bytes())
            != json.loads((ROOT / manifest).read_text())[field]
        ):
            raise ValueError("Protected evaluation fingerprint mismatch")
        paths.append(path)
    with (METRICS / "format_shortcut_experiment/split_groups.csv").open(
        encoding="utf-8-sig", newline=""
    ) as f:
        blocked.update(row["group"] for row in csv.DictReader(f))
    for path in paths:
        with path.open(encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                url = row["url"]
                try:
                    host = urlsplit(url if "://" in url else "//" + url).hostname
                    if host:
                        blocked.add(group(host))
                except ValueError:
                    # Malformed training URLs cannot establish a domain.
                    continue
    return blocked, missing


def source_rows(path, source):
    if source == "phreshphish":
        with path.open(encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                yield (
                    row["url"],
                    {"benign": "benign", "phish": "phishing"}[row["label"]],
                )
        return
    with ZipFile(path) as z:
        (name,) = [n for n in z.namelist() if n.endswith(".csv")]
        with io.TextIOWrapper(z.open(name), encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                if source == "phiusiil":
                    yield row["URL"], {"0": "phishing", "1": "benign"}[row["label"]]
                elif source == "ror" and row["status"] == "active":
                    value = row["links.type.website"]
                    if value.count("://") == 1:
                        yield value, "unlabeled"


def parse(url):
    if not url or any(c.isspace() or ord(c) < 32 for c in url) or "\\" in url:
        return None
    try:
        p = urlsplit(url)
        if (
            p.scheme not in ("http", "https")
            or p.username is not None
            or not p.hostname
        ):
            return None
        if p.port not in (None, 80 if p.scheme == "http" else 443):
            return None
        host = p.hostname.rstrip(".").lower().encode("idna").decode()
        domain = group(host)
    except ValueError:
        return None
    if not domain:
        return None
    key = (p.scheme, host, p.path or "/", p.query, p.fragment)
    return key, domain


def audit(rows, blocked):
    seen = {}
    conflicts = set()
    raw = Counter()
    skipped = Counter()
    for url, label in rows:
        raw[
            (
                url.partition(":")[0].lower()
                if url.lower().startswith(("http://", "https://"))
                else "other",
                label,
            )
        ] += 1
        parsed = parse(url)
        if not parsed:
            skipped["unsupported"] += 1
            continue
        key, domain = parsed
        if domain in blocked:
            skipped["previous_domain"] += 1
            continue
        if key in seen:
            skipped["repeat_key"] += 1
            if seen[key][0] != label:
                conflicts.add(key)
            elif url < seen[key][2]:
                seen[key] = (label, domain, url)
            continue
        seen[key] = (label, domain, url)
    strata = defaultdict(dict)
    roots = defaultdict(set)
    for key, (label, domain, url) in seen.items():
        if key in conflicts:
            continue
        bucket = (key[0], label)
        if key[2:] == ("/", "", ""):
            roots[bucket].add(domain)
        # Stable selection, independent of model outputs. Preserve original bytes.
        rank = digest(url.encode())
        by_domain = strata[bucket]
        if domain not in by_domain or rank < by_domain[domain][0]:
            by_domain[domain] = (rank, url)
    selected = []
    coverage = {}
    for bucket in sorted(raw):
        entries = strata[bucket]
        coverage["/".join(bucket)] = {
            "rows": raw[bucket],
            "eligible_domains": len(entries),
            "plain_root_domains": len(roots[bucket]),
        }
        if bucket[1] == "unlabeled":
            continue
        # Select domains before rows so high-volume domains have no advantage.
        for domain in sorted(entries, key=lambda d: digest(d.encode()))[:CAP]:
            selected.append((*bucket, domain, entries[domain][1]))
    return {
        "coverage": coverage,
        "excluded_rows": dict(skipped),
        "conflicting_keys_removed": len(conflicts),
    }, selected


def compare(rows):
    if not rows:
        return {}
    schemes, labels, domains, urls = zip(*rows)
    y = np.array([int(label == "phishing") for label in labels])
    domains = np.asarray(domains)
    schemes = np.asarray(schemes)
    results = {}
    suffixes = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
    for name, expected in MODEL_HASHES.items():
        path = ROOT / f"sentinelti/models/url_classifier_{name}.joblib"
        if digest(path.read_bytes()) != expected:
            raise ValueError(f"Unexpected {name} artifact")
        artifact = joblib.load(path)
        if artifact["metadata"]["threshold"] != 0.75:
            raise ValueError("Inconsistent model thresholds")
        if not results:
            names = artifact["feature_names"]
            X = feature_matrix(urls, names)
        elif names != artifact["feature_names"]:
            raise ValueError("Inconsistent feature order")
        model = artifact["model"]
        # LightGBM assigned positional column names during the original fit.
        inputs = pd.DataFrame(X, columns=model.feature_name_) if name == "lgbm" else X
        scores = model.predict_proba(inputs)[:, 1]
        verdicts = offline_verdicts(urls, scores, 0.75, suffixes)
        results[name] = {}
        for scheme in ("http", "https"):
            mask = schemes == scheme
            results[name][scheme] = summarize(
                y[mask], scores[mask] >= 0.75, verdicts[mask], domains[mask]
            )
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source", choices=["ror", "phiusiil", "phreshphish"], required=True
    )
    parser.add_argument("paths", type=Path, nargs="+")
    args = parser.parse_args()
    blocked, missing = restricted_domains()
    paths = sorted(args.paths)
    if len(paths) != len(set(paths)):
        parser.error("Duplicate input")
    if args.source != "phreshphish" and len(paths) != 1:
        parser.error("Provide one source archive")
    if not all(p.is_file() for p in paths):
        parser.error("Missing input")
    report, selected = audit(
        (row for path in paths for row in source_rows(path, args.source)), blocked
    )
    report.update(
        source=args.source,
        purpose="exploratory only",
        missing_exclusions=missing,
        inputs_sha256=[digest(p.read_bytes()) for p in paths],
        max_domains_per_scheme_and_class=CAP,
        threshold=0.75,
        models_sha256=MODEL_HASHES if selected else {},
        results=compare(selected),
    )
    print(json.dumps(report, sort_keys=True, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
