# SentinelTI session handoff

**Resume on [research/dataset-coverage](https://github.com/dong-quan-tran/SentinelTI/tree/research/dataset-coverage).** Check the latest branch head and any open PRs first. If this branch has been merged, continue on updated main.

## Current decision and next step

**Keep the shipped XGBoost model.** [Trial 3d7788d](https://github.com/dong-quan-tran/SentinelTI/commit/3d7788d739f257ca4d0f8a87210cdb0d6db873e2) added 726 historical HTTP examples from 50 existing training domains. It included no plain homepages. All 927 benign HTTP homepages in Hannousse still triggered warnings. The same-source challenge improved from 1,350 to 519 false alarms, but the candidate missed 11 more phishing URLs than the retrained control on Hannousse. See the [trial design](model_metrics/HTTP_COVERAGE_V1.md) and [aggregate metrics](model_metrics/http_coverage_v1.json). These results are diagnostic. The private experimental model and run scripts are not required to start the next experiment.

**Batch 001 complete.** [Review results](model_metrics/homepage_review_v1/README.md#batch-001) cover positions 1–500 of the verified review queue. Codex approved 21 experimental examples and withheld 479. The supplement loader accepted all 21. No training ran. Private files are in `../homepage-data/review500/batch-001-private.zip` in the original workspace. Verify the CSV, manifest and ledger against [these fingerprints](model_metrics/homepage_review_v1/batch_001.json) before reuse. If missing, recover the private archive or repeat the review. The aggregate report alone cannot recreate approvals.

**Batch 002 complete.** [Review results](model_metrics/homepage_review_v1/README.md#batch-002) cover positions 501–1,000. Codex approved 42 for experimental use and withheld 458. The combined supplement passed validation with 63 unique domains, including 21 apex hosts. No training ran. The private archive at `../homepage-data/review1000/batch-002-private.zip` contains the second ledger and both the second and combined supplements. Verify [fingerprints](model_metrics/homepage_review_v1/batch_002.json) before reuse. Retain the first archive for its evidence.

**Batch 005 complete.** [Results](model_metrics/homepage_review_v1/README.md#batch-005) cover positions 2,001–2,500. The loader accepted 27 experimental examples including 0 businesses and 10 apex hosts. Across 2,500 reviews the reports count 184 approvals including 73 apex hosts. No training ran.

The batch 005 workspace verified the original archives for batches 001, 002 and 004 and validated 133 unique examples including batch 005. Its private backup is `../homepage-data/review2500/batch-005-private.zip`. The combined files omit the 51 approvals from batch 003. Recover `batch-003-private.zip` from its original workspace before combining all five. Check each ledger, manifest and CSV against its batch JSON with `verify_archive` in `scripts/resume_homepage_review.py`. Check the partial combined files against `verified_batches_001_002_004_005` in [batch 005](model_metrics/homepage_review_v1/batch_005.json). Revalidate all rows together before training.

Restore both protected CSVs from the private evaluation ZIP and the queues from `sentinelti-homepage-queues-v1.zip` if needed. Use the [resume command](model_metrics/homepage_review_v1/README.md#resume-a-review) with batch 7 and a fresh output directory. Its optional archive check covers only the first two batches.

**Batch 006 is parked.** Positions 2,501–3,000 passed the protected, reserved and previous queue overlap checks. The records review covered 500 candidates, including 68 businesses and 147 apex hosts with 23 in both groups. The 167 records withheld include 62 directory mismatches, 39 with insufficient directory evidence, 31 lacking citations, 28 without historical continuity and 7 with circular sources.

The retry of all 333 pending homepages returned 287 HTTP 503 and 46 HTTP 403 responses. These include 49 businesses and 88 apex hosts. Leave batch 006 parked at the user’s request. Keep these records pending. No batch 006 labels or training runs were added. Keep the cumulative totals at 184 experimental approvals from 2,500 completed reviews. Check the nine business records with ROR aliases and one additional official name from Wikidata P1448 citing the Global LEI Index. Three LEI lookups failed at the proxy. Require the same full identity match in both reads and the same direct permanent HTTPS upgrade.

The private checkpoint in this workspace is `../homepage-data/review3000/batch-006-pending.zip` with SHA-256 `6d6e04a66f2486630180129b8dc3eb21c03c3bf480154b11b3ec02a03b679cca`. Verify the hash before use. The pending ledger is not a training supplement. Use a fresh private directory for repeat checks. If the archive is unavailable, rebuild batch 006 using the resume command and repeat its review.

**Batch 007 is in progress.** Positions 3,001–3,500 cover 500 distinct domains across 132 country codes. All cleared project exclusions, prior queue groups and the reserved pool. Of 39 businesses and 145 apex hosts, 12 are both. Three business aliases appear in both ROR snapshots. No country qualifiers were removed.

Withhold 27 records without historical continuity and one with multiple directory IDs. Of 472 pending, 433 need directory evidence, including 38 businesses and 129 apex hosts. Wikidata returned HTTP 503. The other 39 have Hipo or CISA evidence and returned HTTP 503 twice on homepage checks. Network failures are inconclusive. Neither batch added labels or changed the model.

The private checkpoint is `../homepage-data/review3500/batch-007-pending.zip` with SHA-256 `dd2a83e21350a19b874bdb5148da0783569dd468ba68397dd29320751b16e735`. Verify before using the ledger. If unavailable, use the resume command with `--batch 7` and a fresh output directory. The candidate file SHA-256 is `eef0bbe94a95b482e357b9f3dbcada06372cfbced52eaccf34c16c58b110ecd3`.

**Batch 007 recovery.** The Cloud proxy returned upstream HTTP 503 errors for Wikidata, GitHub and an unrelated HTTP control both inside and outside the command sandbox. No domain grant was missing in the reported policy. The exact cause is unknown. The original chat has a private portable collector at `/workspace/SentinelTI-batch-007.zip` with SHA-256 `c1a7d04e799481622b3db21c2030aea19f03095e1732cf04e81ebf5d44aeae3a`. Use a working connection, extract it and run `python -X utf8 collect.py` with requests and Beautiful Soup installed, or use `run.cmd` on Windows with the Python launcher. The archive was checked and the collector tested with simulated responses on Linux. Live collection remains blocked here. Verify returned evidence against the pinned checkpoint, review identities and exclusions, then validate any supplement. Keep all archives outside Git.

**Next, resume batch 007 when connectivity recovers.** Check directory citations and legal names first, then require the same permanent same-host HTTPS root upgrade and consistent full identity in two HTML samples. Batch 007 starts at position 3,001 in the original review queue (`../homepage-data/final-a/review.jsonl`). Prioritize apex hosts, businesses, healthcare and nonprofits. Preserve 7,937 reserved domains, keep held records out and freeze independently reviewed evaluation domains before training. Apply the [supplement contract](model_metrics/REVIEWED_SUPPLEMENT_CONTRACT.md) and recheck overlap on the combined set.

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
