# SentinelTI session handoff

**Resume on [research/dataset-coverage](https://github.com/dong-quan-tran/SentinelTI/tree/research/dataset-coverage).** Check the latest branch head and any open PRs first. If this branch has been merged, continue on updated main. The branch started at `bf41949`. [Snapshot ac30d67](https://github.com/dong-quan-tran/SentinelTI/commit/ac30d6782065d7af689b47d23263d7ce551a64be) contains the implementation and research. No production model was changed. The branch is for review, with no deployment requested.

## What to read

1. [Roadmap and remaining checks](ROADMAP.md). Step 1 protects scan identity. Step 2 presents the host, action, evidence gaps and retry. Suspicious infrastructure raises benign to suspicious, never lowering a stronger verdict. Keyboard and virtual reader checks passed at 320 and 1280 px. A real screen reader and first-time user sessions are outstanding.
2. [Holdout replay](model_metrics/HOLDOUT_REPLAY.md). The classifier default and the deployed 0.75 cutoff explain the 68 extra misses. All 135,053 reconstructed scores matched. Historical warning detection was 99.18% overall and 86.88% for HTTPS. There were no benign HTTP controls and 92,791 rows shared a hostname with training.
3. [External data, citations, model results and experiment order](model_metrics/source_audit_v1/README.md). The audit used PhiUSIIL, PhreshPhish training metadata and ROR. Three saved models warned on all 1,268 sampled source-labeled benign HTTP examples. On PhreshPhish HTTPS, XGBoost warning detection was 76.82% with 33.98% false alarms. LightGBM reached 81.28% with 35.58% false alarms. Logistic regression reached 62.22% with 25.08% false alarms. These are exploratory sample rates. The final PhiUSIIL HTTPS detection figures are 71.38%, 72.04% and 54.44% respectively after deterministic duplicate handling.
4. [Acceptance policy](model_metrics/model_acceptance.md), [reviewed supplement contract](model_metrics/REVIEWED_SUPPLEMENT_CONTRACT.md) and [artifact policy](model_metrics/FORMAT_SHORTCUT_EXPERIMENTS.md#artifact-policy). Keep row-level evidence private. Reports alone do not recreate the source archives.
5. [Paired historical comparison](model_metrics/UNSEEN_DOMAINS.md). XGBoost warned on 382 of 515 malicious HTTPS rows on unseen domains. LightGBM gained three detections at the cost of 29 extra false alarms. Keep the baseline.

6. [HTTPS diagnostics](model_metrics/HTTPS_DIAGNOSTICS.md). All 133 unseen-domain misses were negative at both stages. Combined rules added 47 detections and 127 false alarms. Leave the model and cutoff unchanged.

## Pick up here

Bare domains now use HTTPS for scoring, DNS and heuristics. Explicit HTTP links retain HTTP. Keep the submitted address for scan fingerprints and AI follow-ups. Local verification passed 662 backend tests, 62 frontend tests, lint, the production build and the local gateway flow with DNS disabled and AI stubbed.

**Step 3 remains open.** Both local-only files were restored from the original ZIP and verified in the research workspace. Check them again in a fresh checkout. The manifest hashes are authoritative. Both paths are ignored by Git.

- `docs/model_metrics/hannousse_external_eval_v1/urls.csv` — 7,461 rows. [Manifest](model_metrics/hannousse_external_eval_v1/manifest.json).
- `docs/model_metrics/external_http_path_challenge_v1/urls.csv` — 1,350 rows. [Manifest](model_metrics/external_http_path_challenge_v1/manifest.json).

The [existing-domain HTTP trial](model_metrics/HTTP_COVERAGE_V1.md) did not justify promotion. Keep the production model unchanged. See the [backup note](model_metrics/FORMAT_SHORTCUT_EXPERIMENTS.md#artifact-policy). A downloaded upstream dataset is not the exact filtered export. Never replace the expected hashes with those of a new selection.

From the project root run `python -m scripts.restore_evaluations` to check the current files. If either is missing, ask for the original backup ZIP or the two original evaluation folders with their names preserved. Check a backup before applying it.

```sh
python -m scripts.restore_evaluations /path/to/backup.zip
python -m scripts.restore_evaluations /path/to/backup.zip --apply
python -m scripts.restore_evaluations
```

The same commands accept a folder. Only exact matches are restored. Wrong existing files are never replaced. The command does not upload files or approve a training run.

After recovery, repeat exclusions in a new report directory. Freeze independently reviewed evaluation domains and labels before choosing training examples. Keep the inspected samples for diagnostics. The PhreshPhish test split was untouched. The registry yielded 43,716 potentially useful HTTP plain-root domains under the available exclusions. The [cross-source screen](model_metrics/source_audit_v1/README.md#registry-overlap-check) removed 3,262 overlapping domains, leaving a preliminary upper bound of 40,454. They remain unlabeled. Do not infer safety from registration or fabricate review attribution.

For the first trial change training coverage alone. Compare a paired full-feature XGBoost control against a reviewed benign supplement on new domains, retaining weights, feature order, threshold and verdict rules. Later test HTTPS phishing coverage separately. See the source audit for the proposed model comparison, time holdout, calibration and final gates. Update this handoff and the roadmap when work lands.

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

After adding the paired comparison, 623 backend tests passed locally and two runs produced byte-identical aggregate reports. The unchanged frontend passed 55 tests, lint and build. Two holdout replays and two runs of each external audit produced byte-identical reports with their respective inputs. The full external audit requires separate source downloads. Do not commit those downloads or rely on a previous chat's temporary files.

The subsequent [gateway and CLI checks](ROADMAP.md#5-verify-and-release) bring
the local totals to 627 backend tests and 61 frontend tests. The gateway suite
uses simulated upstream responses. A separate local run connected the gateway
to FastAPI with DNS disabled and stub AI, verified a changed-evidence conflict
and recovered on a new scan. The original evaluation backups are still needed
for the reviewed training experiment.
