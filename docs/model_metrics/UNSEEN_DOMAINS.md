# How well do warnings transfer to new domains?

**Keep XGBoost as the baseline.** All three saved models fell short of the
[95% detection target](model_acceptance.md) for malicious HTTPS examples
on domains absent from training. The combined rate hides this gap because
9,065 of 9,581 malicious examples used HTTP and XGBoost warned on all of them.
There were no benign HTTP controls in this subset.

## HTTPS results

Each model scored the same 515 malicious and 22,400 benign examples from
484 and 21,117 distinct registrable domains respectively. A warning includes
both suspicious and malicious verdicts.

| Saved classifier | Malicious URLs flagged | Detection (95% interval) | Benign URLs flagged |
| --- | ---: | ---: | ---: |
| XGBoost | 382 | 74.17% (70.52–78.03%) | 153 (0.68%) |
| LightGBM | 385 | 74.76% (71.09–78.47%) | 182 (0.81%) |
| Logistic regression | 330 | 64.08% (60.08–68.71%) | 166 (0.74%) |

LightGBM detected 18 cases XGBoost missed but lost 15 detections. Its net
change was +0.58 percentage points (paired 95% interval −1.76 to +2.93).
It introduced 55 false alarms and removed 26, a net increase of 0.13 points
(95% interval +0.04 to +0.21). This sample gives little reason to switch.
The [external audit](source_audit_v1/README.md) also found much higher false
alarm rates on other sources. No single table estimates live performance.

## Reproduction and limits

Run twice from the project root with the project dependencies installed.

```sh
python -m scripts.compare_unseen > run-1.json
python -m scripts.compare_unseen > run-2.json
python -c "from pathlib import Path as P; assert P('run-1.json').read_bytes() == P('run-2.json').read_bytes()"
```

The [comparison](../../scripts/compare_unseen.py) checks the dataset, split
and saved artifact hashes, feature order, selected feature values and test labels.
It follows the [historical replay](HOLDOUT_REPLAY.md) for suffix grouping and
excludes 101,775 rows sharing a registrable domain with training and 1,290
without a registrable domain. The remaining 31,988 include eight examples
outside HTTP and HTTPS. Scoring uses the saved 0.75 model cutoff and the
research branch's final verdict rules with DNS unavailable. No URL is visited.

The [aggregate report](unseen_domains.json) separates model decisions,
warnings and malicious-only verdicts. It computes paired changes by subtracting
the two warning indicators on each row, then resampling whole domains within
each class 2,000 times with seed 42. The percentile intervals describe sampling
variation only. Domain-macro changes give each domain equal weight. Classes
with fewer than 100 domains have no interval. An undercovered group cannot
pass the screen.

These historical rows have already informed development. Point estimates
within the targets for the pooled group cannot override failed or undercovered
groups. The next evaluation needs independent reviewed domains, legitimate
HTTP controls and enough malicious HTTPS examples before any promotion.
