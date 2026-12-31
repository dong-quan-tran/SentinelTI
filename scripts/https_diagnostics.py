"""Offline HTTPS error analysis. Emit aggregates only and never fit a model."""

import json
import platform
from importlib.metadata import version
from urllib.parse import urlsplit

import joblib
import numpy as np
import tldextract
from sklearn.metrics import average_precision_score, precision_recall_curve

from scripts.replay_holdout import (
    DATA,
    METRICS,
    MODEL,
    ROOT,
    counts,
    dataset_identity,
    digest,
    domain_interval,
    feature_matrix,
    offline_verdicts,
)
from sentinelti.ml.dataset import load_real_rows
from sentinelti.ml.train import stratified_holdout


def calibration(y, scores):
    """Equal-width bins, with the right endpoint included in the last bin."""
    indices = np.minimum((scores * 10).astype(int), 9)
    bins = []
    error = 0.0
    for index in range(10):
        mask = indices == index
        if not mask.any():
            continue
        observed = float(y[mask].mean())
        predicted = float(scores[mask].mean())
        error += mask.mean() * abs(predicted - observed)
        bins.append(
            {
                "lower_bound": index / 10,
                "rows": int(mask.sum()),
                "mean_score": predicted,
                "observed_fraction": observed,
            }
        )
    return {
        "bins": bins,
        "ece": float(error),
        "brier": float(np.mean((scores - y) ** 2)),
        "constant_prevalence_brier": float(y.mean() * (1 - y.mean())),
    }


def precision_at_prevalence(recall, fpr, prevalence):
    true = recall * prevalence
    total = true + fpr * (1 - prevalence)
    return true / total if total else None


def ranking(y, scores):
    # Compare feasible points without interpolating through tied scores.
    precision, recall, _ = precision_recall_curve(y, scores)
    return {
        "average_precision": float(average_precision_score(y, scores)),
        "best_precision_at_minimum_recall": {
            str(target): float(precision[recall >= target].max())
            for target in (0.75, 0.9, 0.95)
        },
    }


def diagnose(y, scores, verdicts, domains, cutoff):
    if not (y.shape == scores.shape == verdicts.shape == domains.shape and y.ndim == 1):
        raise ValueError("Expected aligned one-dimensional inputs")
    if (
        set(y.tolist()) != {0, 1}
        or not np.isin(verdicts, ["benign", "suspicious", "malicious"]).all()
    ):
        raise ValueError("Both classes and valid verdicts are required")
    if not ((scores >= 0) & (scores <= 1)).all():
        raise ValueError("Invalid score")
    scores = scores.astype(float)
    model = scores >= cutoff
    warning = verdicts != "benign"

    def metrics(predicted):
        result = counts(y, predicted)
        total = result["tp"] + result["fp"]
        result["precision"] = result["tp"] / total if total else None
        result["projected_precision"] = {
            str(p): precision_at_prevalence(
                result["recall"], result["false_positive_rate"], p
            )
            for p in (0.001, 0.01, 0.05)
        }
        return result

    transitions = {}
    for label, group in (("benign", y == 0), ("malicious", y == 1)):
        transitions[label] = {
            "both_positive": int((group & model & warning).sum()),
            "model_only": int((group & model & ~warning).sum()),
            "warning_only": int((group & ~model & warning).sum()),
            "both_negative": int((group & ~model & ~warning).sum()),
            "warning_rate_95": domain_interval(domains[group], warning[group]),
            "distinct_error_domains": int(
                np.unique(domains[group & (warning != y)]).size
            ),
        }
    return {
        "rows": len(y),
        "prevalence": float(y.mean()),
        "calibration": calibration(y, scores),
        "ranking": ranking(y, scores),
        "model": metrics(model),
        "warning": metrics(warning),
        "transitions": transitions,
    }


def run():
    reference = json.loads((METRICS / "unseen_domains.json").read_text())
    history = json.loads((METRICS / "holdout_replay.json").read_text())
    identity = dataset_identity(
        DATA.read_bytes(), history["dataset"]["baseline_sha256"]
    )
    if digest(MODEL.read_bytes()) != reference["model_sha256"]["xgb"]:
        raise ValueError("Unexpected model")
    artifact = joblib.load(MODEL)
    cutoff = reference["threshold"]
    urls, labels = load_real_rows(
        str(DATA), benign_label_value="benign", malicious_label_value="malicious"
    )
    train, test, y_train, y = stratified_holdout(np.arange(len(urls)), labels)
    for key, indices in (("train", train), ("test", test)):
        if (
            digest(indices.astype("<i8").tobytes())
            != history["split"]["filtered_row_ids_sha256"][key]
        ):
            raise ValueError("Split mismatch")

    suffixes = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=())
    seen = {suffixes(urls[i]).top_domain_under_public_suffix for i in train}
    domains = np.array([suffixes(urls[i]).top_domain_under_public_suffix for i in test])
    known = np.isin(domains, list(seen))
    unseen = (domains != "") & ~known
    if (
        digest(test[unseen].astype("<i8").tobytes())
        != reference["selected_row_ids_sha256"]
    ):
        raise ValueError("Domain grouping changed")
    https = np.array([urlsplit(urls[i]).scheme == "https" for i in test])
    train_https = np.array([urlsplit(urls[i]).scheme == "https" for i in train])
    groups = {}
    for key, mask in (
        ("unseen", unseen & https),
        ("seen", known & https & (domains != "")),
    ):
        selected = [urls[i] for i in test[mask]]
        features = feature_matrix(selected, artifact["feature_names"])
        if (
            cutoff != artifact["metadata"]["threshold"]
            or not np.array_equal(y, artifact["y_test"])
            or not np.allclose(features, artifact["X_test"][mask], atol=1e-12, rtol=0)
        ):
            raise ValueError("Model or feature mismatch")
        scores = artifact["model"].predict_proba(features)[:, 1]
        verdicts = offline_verdicts(selected, scores, cutoff, suffixes)
        groups[key] = diagnose(y[mask], scores, verdicts, domains[mask], cutoff)
        groups[key]["row_ids_sha256"] = digest(test[mask].astype("<i8").tobytes())

    for output, source in (("warning", "final_warning"), ("model", "model")):
        expected = reference["groups"]["https"]["xgb"][source]
        if any(
            groups["unseen"][output][k] != expected[k] for k in ("tn", "fp", "fn", "tp")
        ):
            raise ValueError("Unseen HTTPS counts differ from paired comparison")
    return {
        "scope": "Historical HTTPS only, DNS offline, no tuning or release decision",
        "threshold": cutoff,
        "training_https_rows": int(train_https.sum()),
        "training_https_malicious": int(y_train[train_https].sum()),
        "training_malicious": int(y_train.sum()),
        "https_without_domain": int((https & (domains == "")).sum()),
        "dependencies": {k: version(k) for k in history["dependencies"]},
        "python": platform.python_version(),
        "model_sha256": reference["model_sha256"]["xgb"],
        "data_lf_sha256": identity["lf_sha256"],
        "code_sha256": {
            path: digest((ROOT / path).read_bytes().replace(b"\r\n", b"\n"))
            for path in [*history["code_sha256"], "scripts/https_diagnostics.py"]
        },
        "groups": groups,
    }


if __name__ == "__main__":
    print(json.dumps(run(), sort_keys=True, indent=2, allow_nan=False))
