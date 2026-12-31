import numpy as np
import pytest

from scripts.https_diagnostics import (
    calibration,
    diagnose,
    precision_at_prevalence,
    ranking,
)


def test_calibration_includes_endpoints_and_weights_by_sample_size():
    y = np.array([0, 0, 1, 1])
    result = calibration(y, np.array([0, 0.1, 0.1, 1]))
    assert [b["lower_bound"] for b in result["bins"]] == [0, 0.1, 0.9]
    assert result["bins"][1]["observed_fraction"] == 0.5
    assert result["bins"][2]["rows"] == 1
    assert result["ece"] == pytest.approx(0.2)
    assert result["brier"] == pytest.approx(0.205)
    assert result["constant_prevalence_brier"] == 0.25


def test_tied_scores_cannot_be_split_for_precision():
    y = np.array([0, 1, 0, 0])
    result = ranking(y, np.full(4, 0.7))
    assert result["average_precision"] == 0.25
    assert result["best_precision_at_minimum_recall"]["0.95"] == 0.25


def test_prevalence_projection_and_zero_denominator():
    assert precision_at_prevalence(0.95, 0.05, 0.001) == pytest.approx(
        0.018664, abs=1e-6
    )
    assert precision_at_prevalence(0, 0, 0.1) is None


def test_both_directions_of_changes_and_repeated_domains():
    y = np.repeat([0, 1], 4)
    scores = np.tile([0.75, 0.9, 0.2, 0.1], 2)
    verdicts = np.tile(["malicious", "benign", "suspicious", "benign"], 2)
    result = diagnose(y, scores, verdicts, np.array(list("ababccdc")), 0.75)
    for group in result["transitions"].values():
        assert group["model_only"] == group["warning_only"] == 1
        assert group["both_positive"] == group["both_negative"] == 1
        assert group["distinct_error_domains"] == 1
        assert group["warning_rate_95"] is None
    assert result["warning"]["precision"] == 0.5


@pytest.mark.parametrize("value", [np.nan, np.inf, -0.1, 1.1])
def test_bad_scores_rejected(value):
    with pytest.raises(ValueError, match="Invalid score"):
        diagnose(
            np.array([0, 1]),
            np.array([0, value]),
            np.array(["benign"] * 2),
            np.array(["a", "b"]),
            0.75,
        )


def test_missing_class_and_inconsistent_lengths_rejected():
    with pytest.raises(ValueError, match="Both classes"):
        diagnose(
            np.array([0]), np.array([0]), np.array(["benign"]), np.array(["a"]), 0.75
        )
    with pytest.raises(ValueError, match="aligned"):
        diagnose(
            np.array([0, 1]), np.array([0]), np.array(["benign"]), np.array(["a"]), 0.75
        )
