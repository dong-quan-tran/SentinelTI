"""Compare saved classifiers on the historical subset with unseen domains, offline."""

import json
import platform
from importlib.metadata import version
from urllib.parse import urlsplit

import joblib
import numpy as np
import pandas as pd
import tldextract

from scripts.audit_url_sources import MODEL_HASHES
from scripts.replay_holdout import (
    BOOTSTRAPS,
    DATA,
    METRICS,
    ROOT,
    SPLIT_SEED,
    dataset_identity,
    digest,
    domain_interval,
    feature_matrix,
    offline_verdicts,
    summarize,
)
from sentinelti.ml.dataset import load_real_rows
from sentinelti.ml.train import stratified_holdout


def paired_change(domains, baseline, candidate):
    """Resample the per-row difference by domain, preserving matched outcomes."""
    delta = candidate.astype(int) - baseline.astype(int)
    if not len(delta):
        return None
    _, ids = np.unique(domains, return_inverse=True)
    return {
        "added_warnings": int(np.sum(delta > 0)),
        "removed_warnings": int(np.sum(delta < 0)),
        "row_rate_change": float(delta.mean()),
        "row_rate_change_95": domain_interval(domains, delta),
        "domain_macro_change": float(
            (np.bincount(ids, weights=delta) / np.bincount(ids)).mean()
        ),
    }


def screen(summary, baseline):
    """Check point estimates using integer counts, including exact boundaries."""
    warnings = summary["final_warning"]
    benign = warnings["tn"] + warnings["fp"]
    malicious = warnings["fn"] + warnings["tp"]
    if (
        baseline["fn"] + baseline["tp"] != malicious
        or baseline["tn"] + baseline["fp"] != benign
    ):
        raise ValueError("Comparison requires the same class totals")
    if min(summary["distinct_domains_by_label"].values()) < 100:
        return {"status": "insufficient evidence"}
    criteria = {
        "benign_warning_at_most_5pct": 100 * warnings["fp"] <= 5 * benign,
        "benign_malicious_at_most_1pct": 100 * summary["final_malicious"]["fp"]
        <= benign,
        "detection_at_least_95pct": 100 * warnings["tp"] >= 95 * malicious,
        "detection_drop_at_most_2pp": 100 * (baseline["tp"] - warnings["tp"])
        <= 2 * malicious,
    }
    return {
        "status": "within historical targets"
        if all(criteria.values())
        else "below targets",
        "criteria": criteria,
    }


def compare(y, domains, outcomes):
    reference = outcomes["xgb"][1] != "benign"
    results = {}
    for name, (predictions, verdicts) in outcomes.items():
        summary = summarize(y, predictions, verdicts, domains)
        warnings = verdicts != "benign"
        summary["warning_change_vs_xgb"] = {
            label: paired_change(domains[y == i], reference[y == i], warnings[y == i])
            for i, label in enumerate(("benign", "malicious"))
        }
        results[name] = summary
    for summary in results.values():
        summary["screen"] = screen(summary, results["xgb"]["final_warning"])
    return results


def run():
    history = json.loads((METRICS / "holdout_replay.json").read_text())
    dataset_identity(DATA.read_bytes(), history["dataset"]["baseline_sha256"])
    urls, labels = load_real_rows(
        str(DATA), benign_label_value="benign", malicious_label_value="malicious"
    )
    train, test, _, y = stratified_holdout(np.arange(len(urls)), labels)
    split = history["split"]["filtered_row_ids_sha256"]
    for part, indices in (("train", train), ("test", test)):
        if digest(indices.astype("<i8").tobytes()) != split[part]:
            raise ValueError("Historical split changed")

    # Match the replay's bundled public suffix rules, including its private-host policy.
    suffixes = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
    seen = {suffixes(urls[i]).top_domain_under_public_suffix for i in train}
    domains = np.array([suffixes(urls[i]).top_domain_under_public_suffix for i in test])
    keep = (domains != "") & ~np.isin(domains, list(seen))
    selected = [urls[i] for i in test[keep]]
    domains = domains[keep]
    schemes = np.array([urlsplit(url).scheme.lower() for url in selected])
    outcomes = {}
    names = None
    for name, expected in MODEL_HASHES.items():
        path = ROOT / f"sentinelti/models/url_classifier_{name}.joblib"
        if digest(path.read_bytes()) != expected:
            raise ValueError(f"Unexpected {name} artifact")
        artifact = joblib.load(path)
        if names is None:
            names = artifact["feature_names"]
            features = feature_matrix(selected, names)
        if (
            artifact["feature_names"] != names
            or artifact["metadata"]["threshold"] != 0.75
            or not np.array_equal(artifact["y_test"], y)
            or not np.allclose(artifact["X_test"][keep], features, rtol=0, atol=1e-12)
        ):
            raise ValueError(f"{name} is incompatible with the historical replay")
        model = artifact["model"]
        inputs = (
            pd.DataFrame(features, columns=model.feature_name_)
            if name == "lgbm"
            else features
        )
        scores = model.predict_proba(inputs)[:, 1]
        outcomes[name] = (
            scores >= 0.75,
            offline_verdicts(selected, scores, 0.75, suffixes),
        )

    masks = {
        "all": np.ones(len(selected), dtype=bool),
        "https": schemes == "https",
        "http": schemes == "http",
        "other_scheme": ~np.isin(schemes, ["http", "https"]),
    }
    return {
        "scope": "Historical diagnostic only. No release or training approval.",
        "model_sha256": MODEL_HASHES,
        "dataset_lf_sha256": history["dataset"]["lf_sha256"],
        "code_sha256": {
            path: digest((ROOT / path).read_bytes().replace(b"\r\n", b"\n"))
            for path in [
                *history["code_sha256"],
                "scripts/compare_unseen.py",
                "scripts/audit_url_sources.py",
            ]
        },
        "threshold": 0.75,
        "dns": "unavailable",
        "python": platform.python_version(),
        "dependencies": {k: version(k) for k in [*history["dependencies"], "lightgbm"]},
        "selected_row_ids_sha256": digest(test[keep].astype("<i8").tobytes()),
        "bootstrap": {"replicates": BOOTSTRAPS, "seed": SPLIT_SEED},
        "groups": {
            group: compare(
                y[keep][mask],
                domains[mask],
                {k: (p[mask], v[mask]) for k, (p, v) in outcomes.items()},
            )
            for group, mask in masks.items()
        },
    }


if __name__ == "__main__":
    print(json.dumps(run(), indent=2, sort_keys=True, allow_nan=False))
