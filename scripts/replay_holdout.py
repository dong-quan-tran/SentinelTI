"""Reproduce the historical XGBoost holdout offline. Emit aggregate JSON only."""

import hashlib
import json
import platform
from importlib.metadata import version
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlparse

import joblib
import numpy as np
import tldextract
from sklearn.metrics import classification_report, confusion_matrix

from sentinelti import scoring
from sentinelti.ml.dataset import load_real_rows
from sentinelti.ml.features import extract_features
from sentinelti.ml.train import HOLDOUT_SIZE, SPLIT_SEED, stratified_holdout

ROOT = Path(__file__).resolve().parents[1]
METRICS = ROOT / "docs/model_metrics"
MODEL = ROOT / "sentinelti/models/url_classifier_xgb.joblib"
DATA = ROOT / "data/urldata.csv"
HISTORY = METRICS / "url_model_xgb_kaggle_20260531_034052.json"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dataset_identity(raw, expected):
    # Git checkouts on Windows and Linux may use different line endings.
    lf = raw.replace(b"\r\n", b"\n")
    if expected not in {digest(lf), digest(lf.replace(b"\n", b"\r\n"))}:
        raise ValueError("Training CSV differs from the deployment baseline")
    return {"sha256": digest(raw), "lf_sha256": digest(lf), "baseline_sha256": expected}


def feature_matrix(urls, names):
    rows = np.empty((len(urls), len(names)), dtype=float)
    for i, url in enumerate(urls):
        features = extract_features(url)
        if [key for key in features if not key.startswith("_")] != names:
            raise ValueError("Feature order differs from the saved model")
        rows[i] = [features[key] for key in names]
    return rows


def offline_verdicts(urls, scores, threshold, suffixes):
    # Scope fixtures to this single-process command. Exercise production rules
    # with precomputed scores and no DNS, remote suffix list, or IP lookup.
    def model_result(url):
        return {
            "url": url,
            "label": int(score >= threshold),
            "prob_malicious": float(score),
            "threshold": threshold,
        }

    labels = []
    with (
        patch.object(scoring, "ml_score_url", model_result),
        patch.object(scoring, "resolve_hostname_to_ip", lambda host: None),
        patch.object(tldextract, "extract", suffixes),
    ):
        for url, score in zip(urls, scores, strict=True):
            labels.append(scoring.enrich_score(url)["final_label"])
    return np.asarray(labels)


def counts(y, predictions):
    if not len(y):
        return {
            "tn": 0,
            "fp": 0,
            "fn": 0,
            "tp": 0,
            "recall": None,
            "false_positive_rate": None,
        }
    tn, fp, fn, tp = confusion_matrix(y, predictions, labels=[0, 1]).ravel()
    return {
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "recall": float(tp / (tp + fn)) if tp + fn else None,
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
    }


BOOTSTRAPS = 2000


def domain_interval(domains, positive):
    """95% percentile interval for the row rate, resampling whole domains."""
    if not len(domains) or "" in domains:
        return None
    unique, ids = np.unique(domains, return_inverse=True)
    if len(unique) < 100:
        return None
    totals = np.bincount(ids)
    hits = np.bincount(ids, weights=positive)
    # Domains with the same (size, hits) are interchangeable for this rate.
    pairs, frequencies = np.unique(
        np.column_stack((totals, hits)), axis=0, return_counts=True
    )
    rng = np.random.default_rng(SPLIT_SEED)
    weights = rng.multinomial(len(unique), frequencies / len(unique), size=BOOTSTRAPS)
    sizes, successes = (weights @ pairs).T
    return np.quantile(successes / sizes, [0.025, 0.975]).tolist()


def summarize(y, predictions, verdicts, domains):
    def metrics(positive):
        return {
            **counts(y, positive),
            "recall_95": domain_interval(domains[y == 1], positive[y == 1]),
            "false_positive_rate_95": domain_interval(
                domains[y == 0], positive[y == 0]
            ),
        }

    coverage = {
        label: len(set(domains[y == i]) - {""})
        for i, label in enumerate(("benign", "malicious"))
    }
    return {
        "rows": len(y),
        "distinct_domains_by_label": coverage,
        "coverage": "insufficient evidence"
        if min(coverage.values()) < 100
        else "historical only",
        "model": metrics(predictions),
        "final_warning": metrics(verdicts != "benign"),
        "final_malicious": metrics(verdicts == "malicious"),
    }


def replay():
    baseline = json.loads((METRICS / "deployment_baseline.json").read_text())
    history = json.loads(HISTORY.read_text())
    model_hash = digest(MODEL.read_bytes())
    if model_hash != baseline["model_sha256"]:
        raise ValueError("Model differs from the deployment baseline")
    identity = dataset_identity(DATA.read_bytes(), baseline["training_csv_sha256"])
    artifact = joblib.load(MODEL)
    model, names = artifact["model"], artifact["feature_names"]
    threshold = baseline["ml_threshold"]
    if (
        threshold != artifact["metadata"]["threshold"]
        or threshold != history["threshold"]
    ):
        raise ValueError("Threshold differs from the deployment baseline")

    urls, labels = load_real_rows(
        str(DATA), benign_label_value="benign", malicious_label_value="malicious"
    )
    train, test, y_train, y = stratified_holdout(np.arange(len(urls)), labels)
    class_counts = {
        f"{part}_{label}": int(np.sum(values == label))
        for part, values in (("train", y_train), ("test", y))
        for label in (0, 1)
    }
    if class_counts != history["class_counts"] or not np.array_equal(
        y, artifact["y_test"]
    ):
        raise ValueError(
            "Holdout labels or class counts differ from the historical run"
        )

    train_urls = {urls[i] for i in train}
    test_urls = [urls[i] for i in test]
    features = feature_matrix(test_urls, names)
    saved = artifact["X_test"]
    if features.shape != saved.shape or not np.allclose(
        features, saved, rtol=0, atol=1e-12
    ):
        raise ValueError("Reconstructed features differ from the saved holdout")

    legacy = model.predict(saved)
    saved_scores = model.predict_proba(saved)[:, 1]
    scores = model.predict_proba(features)[:, 1]
    predicted = scores >= threshold
    report = classification_report(y, legacy, output_dict=True, zero_division=0)
    historical = history["metrics"]["classification_report"]
    if not all(
        np.isclose(report[label][metric], historical[label][metric], rtol=0, atol=1e-12)
        for label in ("0", "1")
        for metric in ("precision", "recall", "f1-score", "support")
    ):
        raise ValueError(
            "Default predictions do not reproduce historical class metrics"
        )

    suffixes = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
    verdicts = offline_verdicts(test_urls, scores, threshold, suffixes)

    def domain(url):
        return suffixes(url).top_domain_under_public_suffix

    train_domains = {domain(url) for url in train_urls} - {""}
    domains = np.array([domain(url) for url in test_urls])
    seen = np.isin(domains, list(train_domains))
    hosts = {urlparse(url).hostname for url in train_urls} - {None}

    def has_feature(name):
        return features[:, names.index(name)] > 0

    groups = {
        "http": has_feature("is_http"),
        "https": has_feature("is_https"),
        "deep_path": features[:, names.index("num_path_segments")] >= 3,
        "login_token": has_feature("login_in_host") | has_feature("login_in_path"),
        "redirect_parameter": has_feature("redirect_param_count"),
        "bare_domain": np.array(
            [
                not urlparse(url).scheme and "/" not in url and "." in url
                for url in test_urls
            ]
        ),
        "all": np.ones(len(test), dtype=bool),
        "seen_domain": seen,
        "unseen_domain": ~seen & (domains != ""),
        "no_registrable_domain": domains == "",
    }
    return {
        "purpose": "Historical replay only. Training and test domains overlap.",
        "model_sha256": model_hash,
        "intervals": {
            "method": "domain bootstrap by class, percentile 95%",
            "replicates": BOOTSTRAPS,
            "seed": SPLIT_SEED,
            "omit": "missing registrable domain or fewer than 100 domains in class",
        },
        "feature_version": artifact["metadata"]["feature_version"],
        "code_sha256": {
            path: digest((ROOT / path).read_bytes().replace(b"\r\n", b"\n"))
            for path in (
                "sentinelti/ml/features.py",
                "sentinelti/ml/dataset.py",
                "sentinelti/ml/train.py",
                "sentinelti/scoring.py",
                "sentinelti/heuristics.py",
                "sentinelti/homoglyphs.py",
                "scripts/replay_holdout.py",
            )
        },
        "python": platform.python_version(),
        "dependencies": {
            name: version(name)
            for name in (
                "numpy",
                "pandas",
                "joblib",
                "scikit-learn",
                "xgboost",
                "tldextract",
                "scipy",
            )
        },
        "dataset": identity,
        "split": {
            "seed": SPLIT_SEED,
            "test_fraction": HOLDOUT_SIZE,
            "stratified": True,
            "class_counts": class_counts,
            "filtered_row_ids_sha256": {
                key: digest(indices.astype("<i8").tobytes())
                for key, indices in (("train", train), ("test", test))
            },
            "test_rows_sharing_url": sum(url in train_urls for url in test_urls),
            "test_rows_sharing_host": sum(
                urlparse(url).hostname in hosts for url in test_urls
            ),
            "shared_registrable_domains": len(train_domains.intersection(domains)),
        },
        "enrichment": {
            "dns": "unavailable",
            "ip_reputation": "unknown",
            "public_suffix_list": "bundled snapshot, public suffixes only",
        },
        "feature_count": len(names),
        "feature_order_matches": True,
        "max_feature_delta": float(np.max(np.abs(features - saved))),
        "feature_differences": {
            key: int(n) for key, n in zip(names, (features != saved).sum(axis=0)) if n
        },
        "classifier_default": counts(y, legacy),
        "historical_class_metrics_match": True,
        "default_disagreements_at_0.5": int(np.sum(legacy != (saved_scores >= 0.5))),
        "deployment_threshold": threshold,
        "saved_vs_rebuilt_score_differences": int(np.sum(scores != saved_scores)),
        "saved_vs_rebuilt_label_differences": int(
            np.sum(predicted != (saved_scores >= threshold))
        ),
        "groups": {
            key: summarize(y[mask], predicted[mask], verdicts[mask], domains[mask])
            for key, mask in groups.items()
        },
    }


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2, sort_keys=True, allow_nan=False))
