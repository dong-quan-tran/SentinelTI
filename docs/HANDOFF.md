# SentinelTI session handoff

**Resume on [research/dataset-coverage](https://github.com/dong-quan-tran/SentinelTI/tree/research/dataset-coverage).** Check the latest branch head and any open PRs first. If this branch has been merged, continue on updated main.

## Current decision and next step

**Keep the shipped XGBoost model.** [Trial 3d7788d](https://github.com/dong-quan-tran/SentinelTI/commit/3d7788d739f257ca4d0f8a87210cdb0d6db873e2) added 726 historical HTTP examples from 50 existing training domains. It included no plain homepages. All 927 benign HTTP homepages in Hannousse still triggered warnings. The same-source challenge improved from 1,350 to 519 false alarms, but the candidate missed 11 more phishing URLs than the retrained control on Hannousse. See the [trial design](model_metrics/HTTP_COVERAGE_V1.md) and [aggregate metrics](model_metrics/http_coverage_v1.json). These results are diagnostic. The private experimental model and run scripts are not required to start the next experiment.

**Batch 001 complete.** [Review results](model_metrics/homepage_review_v1/README.md#batch-001) cover positions 1–500 of the verified review queue. Codex approved 21 experimental examples and withheld 479. The supplement loader accepted all 21. No training ran. Private files are in `../homepage-data/review500/batch-001-private.zip` in the original workspace. Verify the CSV, manifest and ledger against [these fingerprints](model_metrics/homepage_review_v1/batch_001.json) before reuse. If missing, recover the private archive or repeat the review. The aggregate report alone cannot recreate approvals.

**Batch 002 complete.** [Review results](model_metrics/homepage_review_v1/README.md#batch-002) cover positions 501–1,000. Codex approved 42 for experimental use and withheld 458. The combined supplement passed validation with 63 unique domains, including 21 apex hosts. No training ran. The private archive at `../homepage-data/review1000/batch-002-private.zip` contains the second ledger and both the second and combined supplements. Verify [fingerprints](model_metrics/homepage_review_v1/batch_002.json) before reuse. Retain the first archive for its evidence.

**Batch 003 prepared, review pending.** Restored both protected CSVs from the private evaluation ZIP. All 56 PhreshPhish metadata projections and the four other source files matched the pinned hashes. Both regenerated queues and the full summary matched the originals. A private backup named `sentinelti-homepage-queues-v1.zip` contains the two queues and summary. In a new workspace restore the evaluation ZIP separately, compare both queue hashes against the [published summary](model_metrics/homepage_review_v1/summary.json) and run the [resume command](model_metrics/homepage_review_v1/README.md#resume-a-review) without `--archives` if the old evidence is unavailable.

Positions 1,001–1,500 are in `../homepage-data/batch-003/candidates.jsonl` (SHA-256 `7921f54789de87b0524f1a74366835f662a2178ce35ce9ad4df9718efb24bd0f`). All 500 need independent corroboration. They include 28 companies, 67 healthcare organizations and 219 apex hosts across the batch. Neither earlier private archive was recovered. Do not reuse the 63 earlier approvals until their evidence is verified or the reviews are repeated. No new labels or training.

**Next, expand coverage before training.** Continue from position 1,001 in the original review queue (`../homepage-data/final-a/review.jsonl`). Check the [queue fingerprint](model_metrics/homepage_review_v1/summary.json). Prioritize corroborating evidence for apex and non-education homepages. Prioritize additional evidence for businesses and healthcare, with only two and three approvals respectively so far. Preserve 7,937 reserved domains, keep held records out and freeze independently reviewed evaluation domains before training. Apply the [supplement contract](model_metrics/REVIEWED_SUPPLEMENT_CONTRACT.md) and recheck overlap on the combined set.

For the next paired trial, change only training coverage. Keep all 55 features, 400 trees, depth 6, original class weight, 0.75 cutoff and scanner rules fixed. Compare with both a retrained control and the shipped model. Report HTTP homepages, HTTP paths and HTTPS detection separately. Test additional HTTPS phishing coverage in a later trial. See the [acceptance policy](model_metrics/model_acceptance.md) before any promotion.

## What to read

1. [Roadmap and remaining checks](ROADMAP.md). Step 1 protects scan identity. Step 2 presents the host, action, evidence gaps and retry. Suspicious infrastructure raises benign to suspicious, never lowering a stronger verdict. Keyboard and virtual reader checks passed at 320 and 1280 px. A real screen reader and first-time user sessions are outstanding.
2. [Holdout replay](model_metrics/HOLDOUT_REPLAY.md). The classifier default and the deployed 0.75 cutoff explain the 68 extra misses. All 135,053 reconstructed scores matched. Historical warning detection was 99.18% overall and 86.88% for HTTPS. There were no benign HTTP controls and 92,791 rows shared a hostname with training.
3. [External data, citations, model results and experiment order](model_metrics/source_audit_v1/README.md). The audit used PhiUSIIL, PhreshPhish training metadata and ROR. Three saved models warned on all 1,268 sampled source-labeled benign HTTP examples. On PhreshPhish HTTPS, XGBoost warning detection was 76.82% with 33.98% false alarms. LightGBM reached 81.28% with 35.58% false alarms. Logistic regression reached 62.22% with 25.08% false alarms. These are exploratory sample rates. The final PhiUSIIL HTTPS detection figures are 71.38%, 72.04% and 54.44% respectively after deterministic duplicate handling.
4. [Acceptance policy](model_metrics/model_acceptance.md), [reviewed supplement contract](model_metrics/REVIEWED_SUPPLEMENT_CONTRACT.md) and [artifact policy](model_metrics/FORMAT_SHORTCUT_EXPERIMENTS.md#artifact-policy). Keep row-level evidence private. Reports alone do not recreate the source archives.
5. [Paired historical comparison](model_metrics/UNSEEN_DOMAINS.md). XGBoost warned on 382 of 515 malicious HTTPS rows on unseen domains. LightGBM gained three detections at the cost of 29 extra false alarms. Keep the baseline.

6. [HTTPS diagnostics](model_metrics/HTTPS_DIAGNOSTICS.md). All 133 unseen-domain misses were negative at both stages. Combined rules added 47 detections and 127 false alarms. Leave the model and cutoff unchanged.

## Pick up here

Bare domains now use HTTPS for scoring, DNS and heuristics. Explicit HTTP links retain HTTP. Keep the submitted address for scan fingerprints and AI follow-ups. The [offline regression tests](../tests/test_offline_regression.py) run through pytest in CI.

**Step 3 remains open.** Both local-only files were restored from the original ZIP and verified in the research workspace. Check them again in a fresh checkout. The manifest hashes are authoritative. Both paths are ignored by Git.

- `docs/model_metrics/hannousse_external_eval_v1/urls.csv` — 7,461 rows. [Manifest](model_metrics/hannousse_external_eval_v1/manifest.json).
- `docs/model_metrics/external_http_path_challenge_v1/urls.csv` — 1,350 rows. [Manifest](model_metrics/external_http_path_challenge_v1/manifest.json).

The [existing-domain HTTP trial](model_metrics/HTTP_COVERAGE_V1.md) did not justify promotion. Keep the production model unchanged. See the [backup note](model_metrics/FORMAT_SHORTCUT_EXPERIMENTS.md#artifact-policy). A downloaded upstream dataset is not the exact filtered export. Never replace the expected hashes with those of a new selection.

From the project root run `python -m scripts.restore_evaluations` to check the current files. If either is missing, ask for the original `sentinelti-evaluations.zip` backup or the two original evaluation folders with their names preserved. Check a backup before applying it.

```sh
python -m scripts.restore_evaluations /path/to/sentinelti-evaluations.zip
python -m scripts.restore_evaluations /path/to/sentinelti-evaluations.zip --apply
python -m scripts.restore_evaluations
```

The same commands accept a folder. Only exact matches are restored. Wrong existing files are never replaced. The command does not upload files or approve a training run.

With both exclusions restored, the registry screen left 40,439 domains. Stricter checks reduced this to 39,809 distinct candidates, including 31,872 for review. The PhreshPhish test split remains untouched.

## Verification

Use Python 3.12 and Node 24. From the repository root in a fresh virtual environment run the following commands.

```sh
python -m pip install -r requirements.txt
python -m pytest -q
python -m scripts.replay_holdout > replay-local.json
python -m scripts.compare_unseen > unseen-local.json
python -m scripts.https_diagnostics > https-local.json
cd sentinelti/frontend
npm ci
npm run lint
npm test -- --run
npm run build
```

The homepage collection checkpoint passed 696 backend tests, 62 frontend tests, frontend lint and build, and Ruff checks on the new scripts and tests. Two builds reproduced both private files byte for byte.

At the HTTP trial checkpoint, 678 backend and 62 frontend tests passed locally, along with lint and the production build. [GitHub Actions passed](https://github.com/dong-quan-tran/SentinelTI/actions/runs/53022097476). Direct offline scoring confirmed the batch results for all 8,811 external examples. The earlier local gateway check used FastAPI with DNS disabled and stub AI.

The replay commands above cover historical data. They do not recreate the private trial. The [source audit](model_metrics/source_audit_v1/README.md) lists separate downloads and commands for the registry screen. Store generated reports outside tracked paths until checked for private data.
