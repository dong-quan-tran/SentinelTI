from __future__ import annotations

import hashlib
import json
from typing import Any, Dict

from sentinelti import scoring
from sentinelti.ml import predict
from sentinelti.services import model_metadata


def score_fingerprint(result: Dict[str, Any]) -> str:
    """Identify the evidence used for advice without retaining scan history."""
    evidence = {
        key: result.get(key)
        for key in (
            "url", "label", "prob_malicious", "threshold", "heuristic",
            "final_label", "risk", "reasons", "explanation",
        )
    }
    metadata = result.get("model_meta") or {}
    evidence["recommended_threshold"] = metadata.get("recommended_threshold")
    encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def build_model_meta_response() -> Dict[str, Any]:
    metadata = predict.get_loaded_model_metadata()
    return model_metadata.build_model_meta(metadata)


def build_score_response(url: str) -> Dict[str, Any]:
    result = scoring.enrich_score(url)
    model_meta = build_model_meta_response()

    return {
        "schema_version": "1.2",
        "score_fingerprint": score_fingerprint(result),
        "url": result["url"],
        "label": result["label"],
        "prob_malicious": result["prob_malicious"],
        "threshold": model_meta["threshold"],
        "heuristic": result["heuristic"],
        "final_label": result["final_label"],
        "risk": result["risk"],
        "reasons": result["reasons"],
        "explanation": result["explanation"],
        "model_meta": model_meta,
    }


def build_explanation_response(url: str) -> Dict[str, Any]:
    result = scoring.enrich_score(url)
    return result["explanation"]