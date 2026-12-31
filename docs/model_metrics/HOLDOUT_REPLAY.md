# Replaying the historical URL benchmark

The saved classifier and reconstructed features give identical scores on all 135,053 holdout rows. The historical report used a different decision rule from the one deployed. **All 68 extra misses are explained by the threshold.** No model or threshold was changed.

## Reproduce the report

Install the project requirements and run these commands from the repository root in the same Python environment.

```sh
python -m scripts.replay_holdout > replay-1.json
python -m scripts.replay_holdout > replay-2.json
python -c "from pathlib import Path as P; assert P('replay-1.json').read_bytes() == P('replay-2.json').read_bytes()"
```

Two runs produced byte-identical [aggregate results](holdout_replay.json). The report includes the interpreter and dependency versions, source hashes, model and CSV fingerprints, and hashes of ordered filtered row indices encoded as little-endian signed 64-bit integers. The CSV in the Linux checkout uses LF. Converting LF to CRLF reproduces the [baseline](deployment_baseline.json) hash. The command rejects other content changes and checks the model hash before loading the artifact. Only use the trusted repository artifact.

The replay shares row filtering and the stratified 30% split with training (seed 42). It reconstructs all 55 features in artifact order, checks class counts and compares labels with the saved test labels in order. The only numerical differences were 5,121 entropy values, at most 3.56 × 10⁻¹⁵ apart. No score or predicted label changed. DNS is unavailable by design, IP reputation is unknown and the suffix list comes from the installed package. The command neither visits the URLs nor writes individual predictions.

## What changed at the threshold

| Decision rule | Missed malicious rows | Benign rows flagged | Recall |
| --- | ---: | ---: | ---: |
| Original classifier default | 289 | 123 | 99.08% |
| Saved model at 0.75 | 357 | 62 | 98.86% |
| Current final warning, suspicious or malicious | 258 | 719 | 99.18% |
| Current final malicious label alone | 26,917 | 0 | 14.09% |

The [October training change](https://github.com/dong-quan-tran/SentinelTI/commit/2c0a8807f08f06edd38da92234fbd701007909e7) replaced classifier-default predictions with an explicit threshold. The default reproduced both classes’ [May metrics](url_model_xgb_kaggle_20260531_034052.json) and agreed with a 0.50 cutoff on every saved row. The May report has no row-level predictions, so the comparison to that report is aggregate. The last two rows above use current application rules. They measure different outcomes.

## Why this cannot validate a release

- Of 135,053 examples, 92,791 shared a hostname with training and 101,775 shared a registrable domain. No exact URL crossed the split. On the 31,988 rows with unseen registrable domains, the application warned on 9,448 of 9,581 malicious examples (98.61%). Another 1,290 rows had no registrable domain.
- All 29,361 HTTP examples were labeled malicious. There were no bare domains. The replay cannot measure benign HTTP false alarms or bare-domain accuracy.
- For HTTPS, 1,708 of 1,966 malicious examples triggered warnings (86.88%). All 258 missed malicious examples were HTTPS. Scheme and label are heavily correlated in this historical dataset.
- Format groups overlap. Deep paths have at least three nonempty segments. Login tokens and redirect parameters use the existing feature definitions. A login token alone does not establish that a page is a legitimate sign-in.
- Intervals resample whole registrable domains within each class with replacement 2,000 times (seed 42). Each replicate computes the row-weighted rate. The report omits intervals for classes with missing domain assignments or fewer than 100 domains. A zero-width interval after zero observed errors does not prove zero risk.

Keep the deployed model unchanged. The next evaluation needs independently reviewed observed examples, especially benign HTTP and malicious HTTPS, with domain separation and documented provenance. Keep this historical set for regression checks only.
