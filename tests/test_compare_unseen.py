import numpy as np
import pytest

from scripts.compare_unseen import compare, paired_change, screen


def test_domain_pairing_and_determinism():
    domains = np.array(["a"] * 3 + ["b"] + [str(i) for i in range(98)])
    before = np.zeros(len(domains), dtype=bool)
    before[3] = True
    after = np.zeros_like(before)
    after[:3] = True
    result = paired_change(domains, before, after)
    assert result["added_warnings"] == 3
    assert result["removed_warnings"] == 1
    assert result["row_rate_change"] == pytest.approx(2 / 102)
    assert result["domain_macro_change"] == 0
    assert result["row_rate_change_95"] is not None
    assert result == paired_change(domains[::-1], before[::-1], after[::-1])
    assert paired_change(domains, before, before)["row_rate_change_95"] == [0, 0]


def evaluate(false_alarms=5, severe=1, detected=95, baseline=97, distinct=100):
    y = np.repeat([0, 1], 100)
    domains = np.array(
        [str(i % distinct) for i in range(100)] + [str(i) for i in range(100, 200)]
    )
    reference = np.array(["benign"] * (200 - baseline) + ["suspicious"] * baseline)
    verdicts = np.array(
        ["malicious"] * severe
        + ["suspicious"] * (false_alarms - severe)
        + ["benign"] * (200 - false_alarms - detected)
        + ["suspicious"] * detected
    )
    return compare(y, domains, {"xgb": (y, reference), "trial": (y, verdicts)})["trial"]


def test_exact_policy_boundaries_and_distinct_decisions():
    result = evaluate()
    assert result["screen"]["status"] == "within historical targets"
    assert result["model"]["fp"] == 0
    assert result["final_warning"]["fp"] == 5
    assert result["final_malicious"]["fp"] == 1
    assert result["warning_change_vs_xgb"]["malicious"]["removed_warnings"] == 2


@pytest.mark.parametrize(
    "params,criterion",
    [
        ({"false_alarms": 6}, "benign_warning_at_most_5pct"),
        ({"severe": 2}, "benign_malicious_at_most_1pct"),
        ({"detected": 94, "baseline": 96}, "detection_at_least_95pct"),
        ({"baseline": 98}, "detection_drop_at_most_2pp"),
    ],
)
def test_individual_failures(params, criterion):
    result = evaluate(**params)["screen"]
    assert result["status"] == "below targets"
    assert [key for key, passed in result["criteria"].items() if not passed] == [
        criterion
    ]


def test_insufficient_coverage_is_never_a_pass():
    assert evaluate(distinct=99)["screen"] == {"status": "insufficient evidence"}
    labels = np.ones(100, dtype=int)
    result = compare(
        labels,
        np.arange(100).astype(str),
        {
            "xgb": (labels, np.full(100, "malicious")),
        },
    )["xgb"]
    assert result["warning_change_vs_xgb"]["benign"] is None
    assert result["screen"]["status"] == "insufficient evidence"


def test_inconsistent_baseline_class_counts():
    with pytest.raises(ValueError, match="class totals"):
        screen(evaluate(), {"tn": 100, "fp": 0, "fn": 0, "tp": 99})
