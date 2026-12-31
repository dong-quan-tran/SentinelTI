# Which data should SentinelTI use next?

**Decision.** Keep the current XGBoost model as the comparison baseline. Do not replace it with either saved alternative. First test whether reviewed training examples from previously unseen domains reduce HTTP false alarms without losing HTTPS phishing detection. Freeze the evaluation domains before selecting training examples.

## Findings

The [historical replay](../HOLDOUT_REPLAY.md) found no benign HTTP examples and substantial train/test domain overlap. Changing the classifier alone did not solve that problem in this audit. Each of three classifiers warned on all 1,268 source-labeled benign HTTP examples and all 5,000 phishing HTTP examples sampled from PhreshPhish. These warnings include suspicious and malicious verdicts. XGBoost marked 12 of those 1,268 benign examples malicious.

For HTTPS we selected 5,000 domains per class per source. Each cell reports the fraction of source-labeled benign rows receiving a warning and the fraction of phishing rows receiving a warning. Lower is better in the first column of each pair and higher in the second.

| Existing classifier | PhreshPhish false alarms | PhreshPhish detection | PhiUSIIL false alarms | PhiUSIIL detection |
| --- | ---: | ---: | ---: | ---: |
| XGBoost | 33.98% | 76.82% | 5.78% | 71.38% |
| LightGBM | 35.58% | 81.28% | 7.32% | 72.04% |
| Logistic regression | 25.08% | 62.22% | 0.06% | 54.44% |

No pair meets the proposed combination of at most 5% false alarms and at least 95% warning detection. Source composition matters. Every eligible PhiUSIIL benign domain has a plain root example. That dataset supplies no benign HTTP controls. The sources can overlap each other, so keep their results separate.

The model and user-facing verdict must be evaluated separately. On PhreshPhish HTTPS, XGBoost alone detected 2,882 of 5,000 phishing URLs and flagged 1,475 benign URLs at 0.75. The combined verdict detected 3,841 and flagged 1,699. That is a net gain of 959 detections and 224 extra false alarms. The final warning rates have 95% domain bootstrap intervals of 75.58–77.98% detection and 32.70–35.36% false alarms. Sampling intervals cannot account for label quality or deployment differences. An observed 100% is not a guarantee.

## Data decisions and provenance

- **[PhreshPhish](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eca603e0ecd4f698f8d4d226c088659e72681239)**, [Dalton et al.](https://arxiv.org/abs/2507.10854), CC BY 4.0, anti-phishing research. Audited all 498,255 training records from 2024-07-02 through 2025-09-08. Retain its dated phishing and benign examples as historical development evidence. Only 1,680 benign rows use HTTP, with 391 eligible plain-root domains. Preserve the separate test split for a later independent check after exclusion checks. It cannot prove out-of-time performance against a model trained in 2026. No HTML was rendered or used as a predictor. [Aggregate results](phreshphish.json).
- **[PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset)**, Arvind Prasad and Shalini Chandra (2024), [paper](https://doi.org/10.1016/j.cose.2023.103545), CC BY 4.0. Audited 235,795 records. Label 1 means legitimate and 0 means phishing, the reverse of SentinelTI. Excluded one conflicting key. Keep as a separate root-heavy stress test. Do not import its HTML or source-specific features. [Aggregate results](phiusiil.json).
- **[Research Organization Registry v2.16](https://zenodo.org/records/24378467)**, 2026-11-19, [CC0](https://ror.readme.io/docs/data-dump). Of 148,516 active records, 143,675 had a single website field containing exactly one scheme delimiter. After exclusions, 43,716 distinct domain groups had an HTTP plain root. Use this as a review queue only. Affiliation does not verify safety or confirm that a recorded link still works. All rows remain unlabeled and unscored. Institutional sites alone cannot represent consumer traffic. [Coverage](ror.json).
- **[PhishTank](https://www.phishtank.org/developer_info.php)** could supply dated, verified phishing records for a later time window. Store the verification date and distinguish positive feed membership from absence. **[Tranco](https://tranco-list.eu/)** can help stratify popularity, but a domain rank supplies neither an observed URL nor a safety label. Neither source was included in the measurements.
- **Previously used sources.** Keep the Hannousse and HTTP path challenges in regression testing. The [prior weak-label experiment](../FORMAT_SHORTCUT_EXPERIMENTS.md) worsened both saved-test recall and false alarms. Do not pool those rows with a fresh test.

These are transformed aggregate analyses under the source terms ([CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)). No source URLs, page content or row predictions are redistributed here.

## Reproduce the audit

Use the project environment. This run used Python 3.12, NumPy 2.6.0, pandas 3.0.0, XGBoost 3.2.0, LightGBM 4.6.0, scikit-learn 1.8.0, tldextract 5.3.1 and joblib 1.5.3. Keep source files outside the repository. Obtain the original ZIPs linked above. For the pinned PhreshPhish revision, project only the four metadata columns from local training shards using PyArrow 25.0.0. The following produces the same CSV layout as the metadata-only range reads used here.

```python
import csv
from pathlib import Path
import pyarrow.parquet as pq

fields = ["sha256", "url", "label", "date"]
for path in sorted(Path("data").glob("train-*.parquet")):
    table = pq.read_table(path, columns=fields)
    with open(f"st-{path.stem}.csv", "x", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(table.to_pylist())
```

From the project root, pass the 56 training projections in filename order. The command reads local files and prints only aggregate JSON.

```sh
python -m scripts.audit_url_sources --source phreshphish /path/to/st-train-*.csv
python -m scripts.audit_url_sources --source phiusiil /path/to/phiusiil.zip
python -m scripts.audit_url_sources --source ror /path/to/v2.16-2026-11-19-ror-data.zip
```

Each report records input hashes in sorted path order. Two runs per source produced byte-identical reports. The audit excludes existing training and holdout domains, saved split groups, manual examples and diagnostic domains. It uses the bundled public suffix list including private rules for grouping. Two local-only protected evaluation CSVs were unavailable, so neither full disjointness nor training eligibility is established. Restoring them changes the exclusion set and requires a new report version.

Only explicit HTTP(S) records with a registrable domain, no credentials and default ports enter comparison. Normalize host case, IDNA, default ports and empty paths for matching. Preserve query strings and fragments. Reject conflicting normalized keys and retain the lexicographically first observed spelling for duplicates. Within each source, scheme and class, choose up to 5,000 domains by SHA-256 order and one observed URL by SHA-256 order per domain. The same domain may appear in different strata. This is a coverage diagnostic, not a natural traffic mixture. Registry rows are excluded from scoring.

All three saved artifacts have the same 55-feature order. The model comparison fixes the cutoff at 0.75 and replays the same application rules with DNS unavailable and reputation unknown. No new training, threshold optimization or live visits occurred. The reports provide model-only, warning and malicious-only counts and 2,000-replicate domain bootstrap intervals. Source labels refer to historical phishing, not all malicious content.

## Registry overlap check

[The preliminary screen](registry_pool.json) started with 43,716 distinct HTTP plain-root domains from active ROR records. Of these, 2,346 matched supported PhiUSIIL inputs and 1,366 matched supported PhreshPhish training URLs. Counting the 450 shared matches once removes 3,262 domains and leaves **40,454 before review**. This checks all parseable in-scope inputs from both sources, including domains outside the 5,000-domain scoring samples. The list is still missing the two protected exclusions. Unsupported URL forms, the untouched test set, other prior experiments and future independent evaluation sets require separate checks. No organization was labeled safe.

```sh
python -m scripts.registry_pool --ror /path/to/v2.16-2026-11-19-ror-data.zip --phiusiil /path/to/phiusiil.zip --phreshphish /path/to/st-train-*.csv
```

This reads the same pinned inputs as above. It requires the recorded input hashes, emits counts only and identifies missing protected files. After restoring them, save new results separately.

## Next experiment, in order

1. **Recover exclusions.** Restore both [protected CSVs](../REVIEWED_SUPPLEMENT_CONTRACT.md) and verify manifest hashes. Exclude the sources and domains inspected here from any untouched final benchmark. Keep rejected and conflicting records separate. Use observed URLs only. For each label record a source ID, collection and review dates, reviewer and independent evidence. Do not infer a collection timestamp from a release date.
2. **Freeze evaluation first.** Assign entire registrable domains to training, validation or final test. Keep shared campaigns and redirect families together where known. Reserve a later observation window after the training cutoff. Exclude domains spanning partitions from the later unseen-domain test. Keep a source-disjoint challenge in addition to the temporal split. Require at least 100 distinct domains per class per group, targeting 500 or more, including HTTP and HTTPS roots, paths, genuine sign-ins and redirects. Evaluate bare domains separately without inventing a scheme. A login substring is not evidence of a real sign-in.
3. **Change one variable.** Use the existing reviewed-new-domains contract for a benign-only coverage trial, one reviewed URL per new group. Compare to a paired XGBoost control on the same saved split, features, weights, 0.75 cutoff and verdict rules. Include multiple sectors beyond research institutions. Then test improved HTTPS phishing coverage in a separate, reviewed trial. Do not train on the diagnostic sample used above.
4. **Compare models on validation.** Start with full-feature XGBoost and LightGBM. Add a character 3–5 gram TF-IDF logistic regression baseline to test lexical patterns missed by hand-engineered features. Fit vocabulary inside each training fold. Use [grouped stratification](https://scikit-learn.org/1.8/modules/generated/sklearn.model_selection.StratifiedGroupKFold.html) within development data only. Consider [URLNet](https://arxiv.org/abs/1802.03162) or [URLTran](https://arxiv.org/abs/2106.05256) only if simpler models fall short at a fixed false-alarm budget. Compare CPU latency, peak memory and artifact size as well as detection.
5. **Choose a decision rule.** Report precision-recall curves, detection at fixed false-alarm rates, domain-macro errors and paired domain-bootstrap changes. Evaluate precision under several declared phishing prevalences. For example, 95% recall and 5% false alarms at 0.1% prevalence imply only 1.87% of warnings are true positives. Treat [calibration](https://scikit-learn.org/stable/modules/calibration.html) and threshold selection as separate experiments using disjoint validation predictions. Measure final user-facing verdicts after applying rules.
6. **Evaluate once.** Freeze settings before opening the final set. Apply all [acceptance gates](../model_acceptance.md) per group, including the two percentage point maximum drop in warning detection. Mark undercovered groups insufficient. Retain the current model if the gates fail. Document rollback before any release.
