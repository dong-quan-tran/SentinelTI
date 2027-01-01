# Improving SentinelTI’s accuracy and usability

**Step 3 is in progress.** The [historical replay](model_metrics/HOLDOUT_REPLAY.md) is reproducible. The [external source audit](model_metrics/source_audit_v1/README.md) is complete. Both protected datasets were restored for the [HTTP trial](model_metrics/HTTP_COVERAGE_V1.md). The [fifth homepage review](model_metrics/homepage_review_v1/README.md#batch-005) retained 27 of 500. Batches 001, 002, 004 and 005 passed joint validation with 133 unique domains. Recover batch 003 before combining all five. Batch 006 is parked after two failed rounds of homepage checks. [Batch 007](HANDOFF.md#current-decision-and-next-step) has 28 withheld and 472 awaiting verification. Resume with businesses and apex hosts when the network recovers. Prepare an independent reviewed dataset before training. Human usability checks remain open. The model stays unchanged while we build stronger evaluation evidence.

[Session handoff](HANDOFF.md) · [Documentation](README.md) · [Model acceptance policy](model_metrics/model_acceptance.md) · [Deployment checklist](VERCEL_RENDER_DEPLOYMENT.md)

## Where we are starting

The audit used [revision 94f4afd](https://github.com/dong-quan-tran/SentinelTI/tree/94f4afdcb408fde67d1719a55bf35160bbce4d43). It measured two different outputs. The model assigns a score. The application combines that score with other signals to produce the verdict people see.

| Check | Observation | How to interpret it |
| --- | --- | --- |
| Two consecutive scans with a delayed AI response | The first scan’s low-risk advice appeared under a high-risk second verdict. | Reproduced with mocked React requests. Fix before adding more AI features. |
| [Manual examples](../data/manual_eval_urls.csv) scored offline | Of 47 labeled benign, 11 were benign, 30 suspicious and 6 malicious. All 60 labeled malicious triggered warnings, including 58 malicious verdicts. | Deliberately difficult fixtures with DNS unavailable. Seven gray or suspicious rows were excluded. These rates cannot estimate live traffic. |
| Historical split replay | 92,791 of 135,053 test URLs shared a hostname with training. No exact URL crossed the split. | Report performance on unseen domains separately. Host overlap alone does not explain the errors. |
| Saved XGBoost model at 0.75 | Replay recall was 98.86% versus [99.08% historically](model_metrics/url_model_xgb_kaggle_20260531_034052.json). Both accuracies round to 99.69%. | The classifier default versus the 0.75 cutoff explains all 68 extra misses. |
| Simulated infrastructure warning | An otherwise low-risk result retained its benign verdict while reporting suspicious infrastructure. | Step 2 now raises that verdict to suspicious and tests the conflict. |

## 1. Keep advice attached to the right scan

- [x] [React tests](../sentinelti/frontend/src/App.test.jsx) cover late success, failure, loading state and repeated scans of the same URL.
- [x] [Each scan](../sentinelti/frontend/src/App.jsx) has a unique cancellation signal. A new scan cancels the previous requests and ignores late updates.
- [x] The frontend sends the original evidence fingerprint. The [AI service](../sentinelti/services/ai_score_service.py) scores again and rejects mismatches before generating advice. [API tests](../tests/test_api_ai.py) cover changed URLs, DNS and scores.

The browser discards the scan on replacement or unmount. The server retains no scan record for this check. It verifies current evidence on every request, so no server-side expiration timer is needed. See the [API contract](../README.md#ai-endpoint).

## 2. Make the verdict easier to act on

**Implementation** · [Verdict card](../sentinelti/frontend/src/components/VerdictCard.jsx), [URL form](../sentinelti/frontend/src/components/UrlForm.jsx) and [scoring](../sentinelti/scoring.py)

- [x] Show the scanned hostname above the verdict. Hide query values by default. If someone edits the input, clearly distinguish the last result from the unscanned address.
- [x] Lead with the recommended action and the strongest supporting evidence. Use “What we checked” for benign results. Move raw model scores and technical notes into details. Avoid presenting the score as a calibrated chance of harm.
- [x] Document which infrastructure signals change the verdict and which provide context. Cover failed DNS, unknown reputation, conflicting evidence and successful checks. Keep the label, color, risk and advice consistent across the UI, API and CLI.
- [x] Announce scan progress and failures to screen readers. Support keyboard operation, visible focus, long hostnames, narrow screens and retry after a failed request.

[Infrastructure policy](../README.md#how-infrastructure-affects-the-verdict) · [Regression tests](../tests/test_scoring.py) · [API and CLI comparison](../tests/test_api.py)

Local checks on the step 2 branch passed 593 Python tests and 55 frontend tests, ESLint and the production build. Chromium with mocked responses at 320 and 1280 px covered keyboard submission, failure, retry, visible focus, a long hostname, hidden query values and expanding both technical details and raw data without horizontal page overflow.

At both widths, axe found a keyboard issue in the raw response panel. After adding it to the tab order, axe reported no violations in the tested states. Guidepup’s virtual reader exposed the hostname, action and missing DNS check without the hidden query value. Real assistive technology and user testing are still needed.

- [ ] Verify announcements with a screen reader. Check progress, failure, retry, and edits after a scan.
- [ ] With first-time users, record which host they believe was scanned, what they would do next and which checks were unavailable. Retest any misunderstandings.

Example when DNS fails on an otherwise low-risk scan

> **example.com**<br>
> No strong warning signs in the URL. We couldn’t check DNS. Verify the domain before signing in.

**Done when** automated tests cover all three verdicts, missing evidence, edited input and retry. Check the flow at 320 px and desktop width, with keyboard navigation and a screen reader. Ask first-time users to identify the scanned host, the next action and any missing checks. Record misunderstandings and retest them.

## 3. Establish a repeatable benchmark

Run `python -m scripts.replay_holdout` from the project root. Two full offline runs produced identical [aggregate results](model_metrics/holdout_replay.json). Historical groups include errors and domain-level intervals where coverage permits. The independent comparison is still pending.

- [x] Add an offline evaluation command that records the model hash, feature code revision, dependency versions, dataset fingerprint, split IDs, thresholds and enrichment settings. Compare against the [saved baseline](model_metrics/deployment_baseline.json).
- [x] Reconstruct the stratified 30% holdout with seed 42 using the [training code](../sentinelti/ml/train.py). Compare class counts, feature order and predictions with the historical run. Document any unavailable inputs and unresolved differences.
- [x] [Compare data sources and the three saved models](model_metrics/source_audit_v1/README.md). All three warned on 1,268 of 1,268 source-labeled benign HTTP examples in the PhreshPhish sample. Keep the model unchanged. These samples are now development evidence.
- [x] [Compare saved models on unseen domains](model_metrics/UNSEEN_DOMAINS.md) with paired uncertainty intervals. All three missed the HTTPS detection target. HTTP lacks benign controls.
- [x] [Trace HTTPS misses and false alarms](model_metrics/HTTPS_DIAGNOSTICS.md). Assess calibration and precision at high recall without tuning on the holdout.
- [x] Add a [verified backup restore command](HANDOFF.md#pick-up-here) and a preliminary [registry overlap check](model_metrics/source_audit_v1/README.md#registry-overlap-check). The subsequent [homepage collection](model_metrics/homepage_review_v1/README.md) applied both restored exclusions and produced 31,872 review candidates and 7,937 reserved domains. No labels were assigned during collection.
- [x] Restore and verify the two local-only evaluation CSVs in the [reviewed data contract](model_metrics/REVIEWED_SUPPLEMENT_CONTRACT.md). Keep independent evaluation domains out of the training queue.
- [ ] Freeze a separate reviewed dataset. Track label provenance, reject conflicting duplicates and keep registrable domains separate across training, validation and final test. Reserve later observations for a time-based check when dates permit.
- [ ] Include observed HTTP and HTTPS URLs, bare domains, deep paths, legitimate sign-ins and redirects. Keep synthetic variants and previously inspected examples in regression tests only.
- [ ] Report model-only and final-verdict confusion matrices, counts, distinct domains, uncertainty intervals and errors by group. Use fixed DNS and reputation fixtures for comparisons. Report live enrichment separately.

**Done when** a second run with identical inputs reproduces the report, domain overlap checks pass, and the historical recall difference is explained or explicitly documented as unresolved. Publish aggregate results following the [artifact policy](model_metrics/FORMAT_SHORTCUT_EXPERIMENTS.md).

## 4. Reduce false alarms without losing detection

Start with the [reviewed supplement contract](model_metrics/REVIEWED_SUPPLEMENT_CONTRACT.md). Change training coverage alone in the first experiment. Hold features, XGBoost settings, threshold and verdict rules constant. Compare candidates on the same validation groups. Only investigate calibration, thresholds or rule changes in separate experiments.

Use the [proposed acceptance criteria](model_metrics/model_acceptance.md) overall and for each adequately covered group. A warning means either suspicious or malicious.

| Final verdict measure | Proposed target |
| --- | --- |
| Benign URLs receiving any warning | At most 5% |
| Benign URLs labeled malicious | At most 1% |
| Malicious URLs receiving a warning | At least 95% |
| Drop in malicious warning detection against baseline | At most 2 percentage points |

Require at least 100 distinct domains per class per group. Mark smaller samples **insufficient evidence**. Report malicious-only detection separately. Select settings on validation data, freeze the candidate and evaluate once on the untouched final set. If it fails, retain the existing model and prepare fresh final evidence for the next decision.

**Done when** the comparison includes all groups, coverage, uncertainty and a written decision to keep or replace the baseline. No candidate replaces the application model automatically.

## 5. Verify and release

- [x] Run the [backend and frontend checks](../README.md#testing) on pushes and pull requests. The backend suite includes [offline scoring regressions](../tests/test_offline_regression.py) for the shipped model and final verdicts.
- [ ] Keep large evaluation runs separate and attach a versioned report to model changes.
- [x] Exercise the [React scan flow through the gateway](../sentinelti/frontend/src/scanFlow.test.jsx) with a simulated upstream. Cover success, timeout, retry, unavailable AI and a delayed response across two scans. Compare [CLI and API verdicts](../tests/test_scan_parity.py) for identical offline inputs, including all three verdicts and an infrastructure warning.
- [ ] Before changing models, verify artifact compatibility and restore the previous model in staging. Record the prior hash, deployment steps and rollback procedure.
- [ ] Before anonymous public access, complete the [deployment checks](VERCEL_RENDER_DEPLOYMENT.md#pre-launch-verification). Monitor failures, latency and verdict distributions without recording private URL contents. Review labeled feedback before attributing a change to model accuracy.

**Release record** — Link the commit, test results, usability observations, evaluation report where applicable, known limitations and rollback instructions. Update this checklist as work lands. Defer additional providers and performance tuning until the core scan flow and evaluation are reliable.
