from __future__ import annotations

import sentinelti.api.dependencies as deps_module
import sentinelti.services.scoring_service as scoring_service_module
from sentinelti.ml import predict as predict_module


def _mock_model_meta(monkeypatch, model_type: str = "xgb"):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "artifact_version": "1.0",
            "model_type": model_type,
            "trained_at": "2026-05-18T03:55:05Z",
            "dataset_name": "kaggle",
            "dataset_source": {"use_real_data": True},
            "feature_version": "v2",
            "threshold": 0.75,
            "threshold_source": "metadata",
            "recommended_threshold": 0.8,
            "recommended_threshold_source": "artifact",
            "metrics": {"roc_auc": 0.999, "average_precision": 0.998},
            "class_labels": {"benign": 0, "malicious": 1},
            "class_counts": {"train_0": 10, "train_1": 5, "test_0": 4, "test_1": 2},
            "training_params": {"n_estimators": 400},
            "top_features": [
                {"feature": "has_ip", "importance": 0.31},
                {"feature": "url_length", "importance": 0.22},
            ],
            "artifact_path": "sentinelti/models/url_classifier_xgb.joblib",
        },
    )


def test_health_returns_ok(client):
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert "version" in body


def test_readiness_returns_available_when_model_loads(client, monkeypatch):
    monkeypatch.setattr(
        predict_module,
        "get_loaded_model_metadata",
        lambda: {"model_type": "xgb"},
    )

    response = client.get("/health/ready")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "checks": {"model": "available"},
    }


def test_readiness_returns_service_unavailable_when_model_fails(client, monkeypatch):
    def fail_to_load_model():
        raise FileNotFoundError("missing artifact")

    monkeypatch.setattr(
        predict_module,
        "get_loaded_model_metadata",
        fail_to_load_model,
    )

    response = client.get("/health/ready")

    assert response.status_code == 503
    assert response.json() == {
        "status": "not_ready",
        "checks": {"model": "unavailable"},
    }


def test_score_url_rejects_overlong_url(client, auth_headers):
    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "x" * 4097},
    )

    assert response.status_code == 422


def test_score_urls_rejects_empty_and_oversized_batches(client, auth_headers):
    empty = client.post(
        "/score-urls",
        headers=auth_headers,
        json={"urls": []},
    )
    oversized = client.post(
        "/score-urls",
        headers=auth_headers,
        json={"urls": ["https://example.com"] * 26},
    )

    assert empty.status_code == 422
    assert oversized.status_code == 422


def test_api_rejects_request_bodies_over_limit(client, auth_headers):
    response = client.post(
        "/score-url",
        headers={**auth_headers, "Content-Type": "application/json"},
        content=b"x" * (128 * 1024 + 1),
    )

    assert response.status_code == 413


def test_score_url_requires_api_key(client):
    response = client.post(
        "/score-url",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"


def test_score_url_rejects_invalid_api_key(client):
    response = client.post(
        "/score-url",
        headers={"X-API-KEY": "wrong-key"},
        json={"url": "https://example.com"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"


def test_score_urls_requires_api_key(client):
    response = client.post(
        "/score-urls",
        json={"urls": ["https://example.com"]},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"


def test_explain_score_requires_api_key(client):
    response = client.post(
        "/explain-score",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"


def test_model_info_requires_api_key(client):
    response = client.get("/model-info")

    assert response.status_code == 401
    assert response.json()["detail"] == "Unauthorized"


def test_score_url_returns_typed_response_with_explanation(client, auth_headers, monkeypatch):
    _mock_model_meta(monkeypatch, model_type="xgb")

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 1,
            "prob_malicious": 0.91,
            "heuristic": {
                "score": 0.82,
                "reasons": ["Suspicious login keyword", "Nested redirect parameter"],
            },
            "final_label": "malicious",
            "risk": "high",
            "reasons": ["Model score above threshold", "Multiple phishing indicators"],
            "explanation": {
                "summary": "This URL looks likely malicious and should be treated as unsafe.",
                "why_flagged": "The machine-learning model assigned a very high malicious probability.",
                "user_action": "Do not open the link or enter credentials.",
                "technical_notes": [
                    "Model score above threshold",
                    "Multiple phishing indicators",
                ],
                "risk": "high",
                "final_label": "malicious",
            },
        },
    )

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://phishy.example/login"},
    )

    assert response.status_code == 200
    body = response.json()

    assert body["schema_version"] == "1.2"
    assert body["url"] == "https://phishy.example/login"
    assert body["label"] == 1
    assert body["prob_malicious"] == 0.91
    assert body["threshold"] == 0.75
    assert body["final_label"] == "malicious"
    assert body["risk"] == "high"

    assert body["heuristic"]["score"] == 0.82
    assert "Suspicious login keyword" in body["heuristic"]["reasons"]

    assert body["explanation"]["summary"] == (
        "This URL looks likely malicious and should be treated as unsafe."
    )
    assert body["explanation"]["risk"] == "high"
    assert body["explanation"]["final_label"] == "malicious"
    assert "Model score above threshold" in body["explanation"]["technical_notes"]

    assert body["model_meta"]["model_type"] == "xgb"
    assert body["model_meta"]["feature_version"] == "v2"
    assert body["model_meta"]["threshold"] == 0.75
    assert body["model_meta"]["threshold_source"] == "metadata"
    assert body["model_meta"]["recommended_threshold"] == 0.8
    assert body["model_meta"]["recommended_threshold_source"] == "artifact"
    assert body["model_meta"]["metrics"]["roc_auc"] == 0.999
    assert body["model_meta"]["metrics"]["average_precision"] == 0.998


def test_score_url_response_contains_expected_top_level_keys(client, auth_headers, monkeypatch):
    _mock_model_meta(monkeypatch)

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 1,
            "prob_malicious": 0.83,
            "heuristic": {"score": 1.2, "reasons": ["login keyword"]},
            "final_label": "suspicious",
            "risk": "medium",
            "reasons": ["Flagged by ML and heuristics"],
            "explanation": {
                "summary": "Suspicious traits detected.",
                "why_flagged": "Elevated model probability.",
                "user_action": "Verify independently.",
                "technical_notes": ["Flagged by ML and heuristics"],
                "risk": "medium",
                "final_label": "suspicious",
            },
        },
    )

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://example.com/login"},
    )

    assert response.status_code == 200
    body = response.json()

    assert set(body.keys()) == {
        "score_fingerprint",
        "schema_version",
        "url",
        "label",
        "prob_malicious",
        "threshold",
        "heuristic",
        "final_label",
        "risk",
        "reasons",
        "explanation",
        "model_meta",
    }


def test_score_urls_returns_results_list_with_explanations(client, auth_headers, monkeypatch):
    _mock_model_meta(monkeypatch, model_type="logreg")

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.11,
            "heuristic": {
                "score": 0.10,
                "reasons": [],
            },
            "final_label": "benign",
            "risk": "low",
            "reasons": ["No major indicators found"],
            "explanation": {
                "summary": "This URL currently appears low risk, although no automated check is perfect.",
                "why_flagged": "The machine-learning model found relatively few malicious patterns.",
                "user_action": "Proceed carefully and verify the destination independently.",
                "technical_notes": ["No major indicators found"],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/score-urls",
        headers=auth_headers,
        json={"urls": ["https://example.com", "https://example.org"]},
    )

    assert response.status_code == 200
    body = response.json()

    assert "results" in body
    assert len(body["results"]) == 2
    assert body["results"][0]["schema_version"] == "1.2"
    assert body["results"][0]["model_meta"]["model_type"] == "logreg"
    assert body["results"][0]["model_meta"]["recommended_threshold"] == 0.8
    assert body["results"][0]["model_meta"]["recommended_threshold_source"] == "artifact"
    assert body["results"][0]["explanation"]["final_label"] == "benign"
    assert body["results"][1]["url"] == "https://example.org"


def test_explain_score_returns_explanation_response(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.02,
            "heuristic": {
                "score": 0.0,
                "reasons": [],
            },
            "final_label": "benign",
            "risk": "low",
            "reasons": [
                "Model predicts benign with probability 0.98 (malicious probability 0.02).",
                "No strong malicious indicators detected by model or heuristics.",
            ],
            "explanation": {
                "summary": "This URL currently appears low risk, although no automated check is perfect.",
                "why_flagged": "The machine-learning model found relatively few malicious patterns.",
                "user_action": "Proceed carefully and still verify the domain manually before sharing sensitive information.",
                "technical_notes": [
                    "Model predicts benign with probability 0.98 (malicious probability 0.02).",
                    "No strong malicious indicators detected by model or heuristics.",
                ],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/explain-score",
        headers=auth_headers,
        json={"url": "https://www.google.com/"},
    )

    assert response.status_code == 200
    body = response.json()

    assert body["final_label"] == "benign"
    assert body["risk"] == "low"
    assert "summary" in body
    assert "why_flagged" in body
    assert "user_action" in body
    assert len(body["technical_notes"]) == 2


def test_model_info_returns_training_notes(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "logreg",
            "threshold": 0.75,
            "threshold_source": "metadata",
            "metrics": {
                "roc_auc": 0.91,
                "average_precision": 0.89,
                "training_notes": [
                    "logreg did not fully converge; consider increasing max_iter",
                ],
            },
            "top_features": [],
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["training_notes"] == [
        "logreg did not fully converge; consider increasing max_iter",
    ]


def test_model_info_defaults_training_notes_to_empty_list(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.75,
            "metrics": {},
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["training_notes"] == []


def test_model_info_filters_invalid_training_notes(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "logreg",
            "threshold": 0.75,
            "metrics": {
                "training_notes": [
                    "logreg did not fully converge",
                    "",
                    "   ",
                    None,
                    123,
                ],
            },
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["training_notes"] == [
        "logreg did not fully converge",
        "123",
    ]


def test_score_url_includes_training_notes_in_model_meta(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "logreg",
            "threshold": 0.75,
            "threshold_source": "metadata",
            "metrics": {
                "roc_auc": 0.91,
                "average_precision": 0.89,
                "training_notes": ["logreg did not fully converge"],
            },
            "top_features": [],
        },
    )

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.21,
            "heuristic": {"score": 0.0, "reasons": []},
            "final_label": "benign",
            "risk": "low",
            "reasons": ["No major indicators found"],
            "explanation": {
                "summary": "This URL currently appears low risk.",
                "why_flagged": "The model found relatively few malicious patterns.",
                "user_action": "Proceed carefully.",
                "technical_notes": ["No major indicators found"],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["training_notes"] == ["logreg did not fully converge"]


def test_model_info_uses_safe_defaults_for_partial_metadata(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.75,
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()

    assert body["model_meta"]["model_type"] == "xgb"
    assert body["model_meta"]["threshold"] == 0.75
    assert body["model_meta"]["threshold_source"] == "metadata"
    assert body["model_meta"]["recommended_threshold"] is None
    assert body["model_meta"]["recommended_threshold_source"] is None
    assert body["model_meta"]["dataset_source"] == {}
    assert body["model_meta"]["metrics"] == {
        "roc_auc": None,
        "average_precision": None,
    }
    assert body["model_meta"]["class_labels"] == {
        "benign": None,
        "malicious": None,
    }
    assert body["model_meta"]["class_counts"] == {
        "train_0": None,
        "train_1": None,
        "test_0": None,
        "test_1": None,
    }
    assert body["model_meta"]["training_params"] == {}


def test_score_url_includes_top_features_in_model_meta(client, auth_headers, monkeypatch):
    _mock_model_meta(monkeypatch, model_type="xgb")

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 1,
            "prob_malicious": 0.88,
            "heuristic": {
                "score": 0.8,
                "reasons": ["Suspicious keyword"],
            },
            "final_label": "malicious",
            "risk": "high",
            "reasons": ["High ML score"],
            "explanation": {
                "summary": "This URL looks likely malicious.",
                "why_flagged": "The model assigned a high malicious probability.",
                "user_action": "Do not open the link.",
                "technical_notes": ["High ML score"],
                "risk": "high",
                "final_label": "malicious",
            },
        },
    )

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://phishy.example/login"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["top_features"] == [
        {"feature": "has_ip", "importance": 0.31},
        {"feature": "url_length", "importance": 0.22},
    ]


def test_model_info_defaults_top_features_to_empty_list(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.75,
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["top_features"] == []


def test_model_info_filters_invalid_top_feature_entries(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.75,
            "top_features": [
                {"feature": "url_length", "importance": 0.42},
                {"feature": "missing_importance"},
                {"importance": 0.5},
                "bad-entry",
                {"feature": "has_ip", "importance": "0.21"},
            ],
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["top_features"] == [
        {"feature": "url_length", "importance": 0.42},
        {"feature": "has_ip", "importance": 0.21},
    ]


def test_model_info_returns_threshold_source_from_metadata(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.6,
            "threshold_source": "env",
            "metrics": {},
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["threshold"] == 0.6
    assert body["model_meta"]["threshold_source"] == "env"


def test_model_info_returns_recommended_threshold_fields(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.75,
            "threshold_source": "metadata",
            "recommended_threshold": 0.82,
            "recommended_threshold_source": "artifact",
            "metrics": {},
            "top_features": [],
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["model_meta"]["recommended_threshold"] == 0.82
    assert body["model_meta"]["recommended_threshold_source"] == "artifact"


def test_model_info_includes_recommended_threshold(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "artifact_version": "1.0",
            "model_type": "xgb",
            "trained_at": "2026-05-18T03:55:05Z",
            "dataset_name": "kaggle",
            "dataset_source": {"use_real_data": True},
            "feature_version": "v2",
            "threshold": 0.8,
            "threshold_source": "metadata",
            "recommended_threshold": 0.3,
            "recommended_threshold_source": "calibrated-grid",
            "metrics": {"roc_auc": 0.99, "average_precision": 0.98},
            "class_labels": {"benign": 0, "malicious": 1},
            "class_counts": {"train_0": 10, "train_1": 5, "test_0": 4, "test_1": 2},
            "training_params": {"n_estimators": 400},
            "top_features": [],
            "artifact_path": "sentinelti/models/url_classifier_xgb.joblib",
            "feature_count": 42,
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()

    assert body["schema_version"] == "1.1"
    assert body["model_meta"]["model_type"] == "xgb"
    assert body["model_meta"]["threshold"] == 0.8
    assert body["model_meta"]["threshold_source"] == "metadata"
    assert body["model_meta"]["recommended_threshold"] == 0.3
    assert body["model_meta"]["recommended_threshold_source"] == "calibrated-grid"
    assert body["model_meta"]["feature_version"] == "v2"


def test_model_info_includes_model_summary(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.75,
            "dataset_name": "urlhaus",
            "trained_at": "2026-05-23T12:00:00Z",
            "top_features": [
                {"feature": "url_length", "importance": 0.9},
                {"feature": "has_ip", "importance": 0.8},
                {"feature": "num_dots", "importance": 0.7},
                {"feature": "num_hyphens", "importance": 0.6},
            ],
            "metrics": {},
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    body = response.json()
    summary = body["model_meta"]["model_summary"]

    assert summary["model_type"] == "xgb"
    assert summary["dataset_name"] == "urlhaus"
    assert summary["trained_at"] == "2026-05-23T12:00:00Z"
    assert summary["top_features"] == [
        {"feature": "url_length", "importance": 0.9},
        {"feature": "has_ip", "importance": 0.8},
        {"feature": "num_dots", "importance": 0.7},
    ]


def test_score_url_includes_model_summary(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "logreg",
            "threshold": 0.75,
            "dataset_name": "dummy",
            "trained_at": "2026-05-23T12:00:00Z",
            "top_features": [
                {"feature": "url_length", "importance": 0.5},
                {"feature": "has_ip", "importance": 0.4},
            ],
            "metrics": {},
        },
    )

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.11,
            "heuristic": {"score": 0.0, "reasons": []},
            "final_label": "benign",
            "risk": "low",
            "reasons": ["No major indicators found"],
            "explanation": {
                "summary": "This URL currently appears low risk.",
                "why_flagged": "The model found relatively few malicious patterns.",
                "user_action": "Proceed carefully.",
                "technical_notes": ["No major indicators found"],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    body = response.json()
    summary = body["model_meta"]["model_summary"]

    assert summary["model_type"] == "logreg"
    assert summary["dataset_name"] == "dummy"
    assert summary["trained_at"] == "2026-05-23T12:00:00Z"
    assert summary["top_features"] == [
        {"feature": "url_length", "importance": 0.5},
        {"feature": "has_ip", "importance": 0.4},
    ]


def test_score_url_uses_effective_threshold_not_recommended(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "artifact_version": "1.0",
            "model_type": "xgb",
            "trained_at": "2026-05-18T03:55:05Z",
            "dataset_name": "kaggle",
            "dataset_source": {"use_real_data": True},
            "feature_version": "v2",
            "threshold": 0.8,
            "threshold_source": "metadata",
            "recommended_threshold": 0.3,
            "recommended_threshold_source": "calibrated-grid",
            "metrics": {"roc_auc": 0.99, "average_precision": 0.98},
            "class_labels": {"benign": 0, "malicious": 1},
            "class_counts": {"train_0": 10, "train_1": 5, "test_0": 4, "test_1": 2},
            "training_params": {"n_estimators": 400},
            "top_features": [],
            "artifact_path": "sentinelti/models/url_classifier_xgb.joblib",
            "feature_count": 1,
        },
    )

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.70,
            "heuristic": {
                "score": 0.15,
                "reasons": [],
            },
            "final_label": "benign",
            "risk": "low",
            "reasons": ["Probability remains below effective model threshold"],
            "explanation": {
                "summary": "This URL currently appears low risk, although no automated check is perfect.",
                "why_flagged": "The effective threshold remains higher than the advisory recommended threshold.",
                "user_action": "Proceed carefully and verify the destination independently.",
                "technical_notes": ["Probability remains below effective model threshold"],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "http://example.com"},
    )

    assert response.status_code == 200
    body = response.json()

    assert body["threshold"] == 0.8
    assert body["label"] == 0
    assert body["prob_malicious"] == 0.70
    assert body["model_meta"]["threshold"] == 0.8
    assert body["model_meta"]["threshold_source"] == "metadata"
    assert body["model_meta"]["recommended_threshold"] == 0.3
    assert body["model_meta"]["recommended_threshold_source"] == "calibrated-grid"


def test_score_url_sets_rate_limit_headers(client, auth_headers, monkeypatch):
    _mock_model_meta(monkeypatch)

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.05,
            "heuristic": {"score": 0.0, "reasons": []},
            "final_label": "benign",
            "risk": "low",
            "reasons": [],
            "explanation": {
                "summary": "Looks low risk.",
                "why_flagged": "",
                "user_action": "Proceed carefully.",
                "technical_notes": [],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    assert response.headers["X-RateLimit-Limit"] == str(deps_module.RATE_LIMIT_REQUESTS)
    assert "X-RateLimit-Remaining" in response.headers
    assert "X-RateLimit-Reset" in response.headers


def test_score_urls_sets_rate_limit_headers(client, auth_headers, monkeypatch):
    _mock_model_meta(monkeypatch)

    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.05,
            "heuristic": {"score": 0.0, "reasons": []},
            "final_label": "benign",
            "risk": "low",
            "reasons": [],
            "explanation": {
                "summary": "Looks low risk.",
                "why_flagged": "",
                "user_action": "Proceed carefully.",
                "technical_notes": [],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/score-urls",
        headers=auth_headers,
        json={"urls": ["https://example.com", "https://example.org"]},
    )

    assert response.status_code == 200
    assert response.headers["X-RateLimit-Limit"] == str(deps_module.RATE_LIMIT_REQUESTS)
    assert "X-RateLimit-Remaining" in response.headers
    assert "X-RateLimit-Reset" in response.headers


def test_explain_score_sets_rate_limit_headers(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.scoring,
        "enrich_score",
        lambda url: {
            "url": url,
            "label": 0,
            "prob_malicious": 0.02,
            "heuristic": {"score": 0.0, "reasons": []},
            "final_label": "benign",
            "risk": "low",
            "reasons": ["No major indicators found"],
            "explanation": {
                "summary": "This URL currently appears low risk.",
                "why_flagged": "Few malicious patterns were detected.",
                "user_action": "Proceed carefully.",
                "technical_notes": ["No major indicators found"],
                "risk": "low",
                "final_label": "benign",
            },
        },
    )

    response = client.post(
        "/explain-score",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    assert response.headers["X-RateLimit-Limit"] == str(deps_module.RATE_LIMIT_REQUESTS)
    assert "X-RateLimit-Remaining" in response.headers
    assert "X-RateLimit-Reset" in response.headers


def test_model_info_sets_rate_limit_headers(client, auth_headers, monkeypatch):
    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        lambda: {
            "model_type": "xgb",
            "threshold": 0.75,
            "metrics": {},
            "top_features": [],
        },
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 200
    assert response.headers["X-RateLimit-Limit"] == str(deps_module.RATE_LIMIT_REQUESTS)
    assert "X-RateLimit-Remaining" in response.headers
    assert "X-RateLimit-Reset" in response.headers


def test_score_url_validation_error_for_missing_url(client, auth_headers):
    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={},
    )

    assert response.status_code == 422
    body = response.json()
    assert "detail" in body
    assert isinstance(body["detail"], list)
    assert body["detail"][0]["type"]


def test_score_urls_validation_error_for_missing_urls(client, auth_headers):
    response = client.post(
        "/score-urls",
        headers=auth_headers,
        json={},
    )

    assert response.status_code == 422
    body = response.json()
    assert "detail" in body
    assert isinstance(body["detail"], list)
    assert body["detail"][0]["type"]


def test_explain_score_validation_error_for_missing_url(client, auth_headers):
    response = client.post(
        "/explain-score",
        headers=auth_headers,
        json={},
    )

    assert response.status_code == 422
    body = response.json()
    assert "detail" in body
    assert isinstance(body["detail"], list)
    assert body["detail"][0]["type"]


def test_score_url_runtime_error_returns_structured_error(client, auth_headers, monkeypatch):
    def boom(_url):
        raise RuntimeError("feature extraction failed")

    monkeypatch.setattr(scoring_service_module.scoring, "enrich_score", boom)

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 500
    assert response.json() == {
        "detail": "Internal scoring error",
        "error_type": "runtime_error",
    }


def test_score_urls_runtime_error_returns_structured_error(client, auth_headers, monkeypatch):
    def boom(_url):
        raise RuntimeError("feature extraction failed")

    monkeypatch.setattr(scoring_service_module.scoring, "enrich_score", boom)

    response = client.post(
        "/score-urls",
        headers=auth_headers,
        json={"urls": ["https://example.com", "https://example.org"]},
    )

    assert response.status_code == 500
    assert response.json() == {
        "detail": "Internal scoring error",
        "error_type": "runtime_error",
    }


def test_explain_score_runtime_error_returns_structured_error(client, auth_headers, monkeypatch):
    def boom(_url):
        raise RuntimeError("explanation failed")

    monkeypatch.setattr(scoring_service_module.scoring, "enrich_score", boom)

    response = client.post(
        "/explain-score",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 500
    assert response.json() == {
        "detail": "Internal scoring error",
        "error_type": "runtime_error",
    }


def test_model_info_runtime_error_returns_structured_error(client, auth_headers, monkeypatch):
    def boom():
        raise RuntimeError("metadata lookup failed")

    monkeypatch.setattr(
        scoring_service_module.predict,
        "get_loaded_model_metadata",
        boom,
    )

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 500
    assert response.json() == {
        "detail": "Internal scoring error",
        "error_type": "runtime_error",
    }


def test_model_info_rate_limit_exceeded_returns_429(client, auth_headers):
    deps_module._rate_limit_store["testclient"] = [
        9999999999.0 for _ in range(deps_module.RATE_LIMIT_REQUESTS)
    ]

    response = client.get(
        "/model-info",
        headers=auth_headers,
    )

    assert response.status_code == 429
    assert response.json()["detail"] == "Rate limit exceeded. Try again later."


def test_score_url_rate_limit_exceeded_returns_429(client, auth_headers):
    deps_module._rate_limit_store["testclient"] = [
        9999999999.0 for _ in range(deps_module.RATE_LIMIT_REQUESTS)
    ]

    response = client.post(
        "/score-url",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 429
    assert response.json()["detail"] == "Rate limit exceeded. Try again later."


def test_score_urls_rate_limit_exceeded_returns_429(client, auth_headers):
    deps_module._rate_limit_store["testclient"] = [
        9999999999.0 for _ in range(deps_module.RATE_LIMIT_REQUESTS)
    ]

    response = client.post(
        "/score-urls",
        headers=auth_headers,
        json={"urls": ["https://example.com", "https://example.org"]},
    )

    assert response.status_code == 429
    assert response.json()["detail"] == "Rate limit exceeded. Try again later."


def test_explain_score_rate_limit_exceeded_returns_429(client, auth_headers):
    deps_module._rate_limit_store["testclient"] = [
        9999999999.0 for _ in range(deps_module.RATE_LIMIT_REQUESTS)
    ]

    response = client.post(
        "/explain-score",
        headers=auth_headers,
        json={"url": "https://example.com"},
    )

    assert response.status_code == 429
    assert response.json()["detail"] == "Rate limit exceeded. Try again later."

def test_api_and_cli_agree_on_conflicting_evidence(
    client, auth_headers, fake_ml_score, monkeypatch, capsys
):
    from sentinelti import cli, scoring

    _mock_model_meta(monkeypatch)
    fake_ml_score(prob=0.02, label=0)
    monkeypatch.setattr(scoring, "resolve_hostname_to_ip", lambda host: "10.0.0.1")
    url = "https://example.com/?key=private-value"
    response = client.post("/score-url", json={"url": url}, headers=auth_headers)
    assert response.status_code == 200
    body = response.json()
    assert (body["final_label"], body["risk"]) == ("suspicious", "medium")
    for command in ("score-url", "score-urls"):
        monkeypatch.setattr("sys.argv", ["sentinelti", command, url])
        cli.main()
        output = capsys.readouterr().out
        assert "example.com — suspicious (medium risk)" in output
        assert body["explanation"]["user_action"] in output
        assert body["explanation"]["why_flagged"] in output
        assert "private-value" not in output
