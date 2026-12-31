# Where HTTPS warnings fall short

**Keep the current model and cutoff.** On historical HTTPS URLs from domains
absent from training, 133 malicious examples across 129 domains received no
warning. All 133 were already negative at the model stage. No positive model
decision was suppressed on this subset. Review data coverage and ranking
before changing the cutoff.

## What the rules changed

There were 515 malicious and 22,400 benign examples. A warning includes
suspicious and malicious verdicts. Precision is the share of positive
decisions that matched a malicious label.

| Decision | Detected | Missed | False alarms | Recall | Precision |
| --- | ---: | ---: | ---: | ---: | ---: |
| XGBoost alone at 0.75 | 335 | 180 | 26 | 65.05% | 92.80% |
| Final warning | 382 | 133 | 153 | 74.17% | 71.40% |

The combined decision retained all 361 model positives. Of 174 additional
warnings, 47 were labeled malicious and 127 benign. That gives the additional
warnings 27.01% precision. This comparison includes the application's score
bands and heuristic rules. It cannot isolate the effect of any one rule.

The 153 false alarms spanned 148 domains. A handful of repeated sites cannot
explain most of them. The warning false-positive rate was 0.68% (95% domain
bootstrap interval 0.58–0.80%). Detection was 74.17% (70.52–78.03%).
If malicious traffic were 0.1%, 1% or 5% and both rates held constant, the
expected share of correct warnings would be 9.80%, 52.31% or 85.11%.
These scenarios illustrate base rates. We have no traffic estimate.

## Training coverage and ranking

Only 4,517 of 73,106 malicious training rows (6.18%) were HTTPS. The
[historical replay](HOLDOUT_REPLAY.md) also shows that every HTTP test row
was malicious. Domain familiarity and the source mix both matter when
interpreting the aggregate results.

| Historical HTTPS subset | Rows | Malicious | Final warning recall | Model average precision |
| --- | ---: | ---: | ---: | ---: |
| Domain present in training | 82,762 | 1,451 | 91.39% | 95.78% |
| Domain absent from training | 22,915 | 515 | 74.17% | 81.07% |

The observed recall gap is 17.21 percentage points using unrounded rates.
The groups differ in prevalence and composition. These data cannot prove
that domain overlap or training coverage caused the gap.

For unseen domains, the best model-only precision among observed operating
points meeting each minimum recall was 81.21% at ≥75%, 13.52% at ≥90% and
5.42% at ≥95%. The last figure means roughly 95 of every 100 positive
decisions would be false alarms at that operating point. Changing the
model cutoff alone also leaves the application's separate verdict rules
in place. No threshold was selected.

## Calibration

For unseen HTTPS domains, the Brier score was 0.00749 versus 0.02197 for
a constant prediction equal to this sample's prevalence. Lower is better.
The ten-bin expected calibration error was 0.23 percentage points, but
22,238 of 22,915 rows fell in the first bin. The aggregate is heavily
weighted toward low scores. In the highest bin the mean score was 98.85%
and the observed malicious fraction was 96.00% (325 rows). Intermediate
bins have as few as 19 rows. Keep the score labeled as a model signal.
A strictly increasing recalibration preserves ranking, so it cannot solve
the precision loss at high recall by itself.

## Next comparison

Once the protected files are restored, freeze independent evaluation domains
before choosing training rows. Keep the planned benign coverage experiment
separate from a later trial adding reviewed HTTPS phishing examples. On
validation data, compare warning recall at the same false-alarm budget,
including the additional warnings introduced by the rules. Reserve separate
data for fitting any calibrator. Apply the [acceptance policy](model_acceptance.md)
on untouched data before considering a release.

## Reproduction

Run `python -m scripts.https_diagnostics` from the repository root. Two
offline runs produced byte-identical [aggregate JSON](https_diagnostics.json).
The [script](../../scripts/https_diagnostics.py) verifies the saved model, CSV,
split, features and labels against the replay and checks unseen-domain error
counts against the [paired comparison](UNSEEN_DOMAINS.md). The suffix list
is bundled, DNS is unavailable, and no example is visited. Intervals use
2,000 within-class domain resamples with seed 42. Calibration uses ten
equal-width bins, assigning 1.0 to the last bin. Precision-recall points
keep tied scores together. This previously examined sample is diagnostic
only. The report contains no individual URLs or predictions.
