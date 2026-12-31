# Adding historical HTTP examples to the shipped training split

**Keep the shipped model.** The candidate reduced false alarms mainly on a challenge drawn from the same source. In the separate Hannousse dataset, it caught 11 fewer phishing examples than a freshly trained control while preventing five net false alarms. Both models missed the proposed 95% detection and 5% false alarm targets.

## Paired results

A warning includes suspicious and malicious verdicts. Rates use historical labels. The [aggregate report](http_coverage_v1.json) includes confusion matrices, distinct domain counts, model hashes, subgroup results and 95% intervals from 2,000 domain bootstrap samples where at least 100 groups were available for a rate.

| Final scanner metric | Shipped | Retrained control | Candidate |
|---|---:|---:|---:|
| Hannousse accuracy (7,461) | 66.26% | 66.43% | 66.34% |
| Phishing warnings (3,824) | 3,554 | 3,558 | 3,547 |
| Benign warnings (3,637) | 2,247 | 2,239 | 2,234 |
| Benign HTTP warnings (2,064) | 2,064 | 2,064 | 2,053 |
| Benign HTTP root-only warnings (927) | 927 | 927 | 927 |
| HTTPS phishing warnings (1,317) | 1,047 | 1,051 | 1,040 |
| Separate HTTP challenge warnings (1,350 benign) | 1,350 | 1,350 | 519 |

On Hannousse the candidate added 20 phishing detections and lost 27 versus the shipped model. The estimated detection change was −0.18 percentage points (95% interval −0.57 to +0.21). All 277 candidate misses were HTTPS. The candidate model alone flagged 417 benign challenge URLs. The final scanner flagged 519, including eight high-risk verdicts. The challenge has no malicious class and shares its [historical source](external_http_path_challenge_v1/manifest.json) with the supplement. Neither dataset is an untouched release test.

## Experiment design

- Start from commit 2599633 and verify the [deployment baseline](deployment_baseline.json) and both protected CSV hashes. Rebuild the shipped stratified split with seed 42, reproducing all saved test labels and test features within 1e-12. Retain the original 315,122 training rows in split order.
- Read the challenge source as one URL per line. Use the legacy HTTP/apex normalizer and bundled suffix list including private suffixes. Deduplicate and exclude existing normalized URLs. Require a domain in both the shipped training set and the saved format experiment training partition. Exclude shipped test, manual, diagnostic and both protected evaluation domain sets. Exclude usernames and nondefault ports. Sort by SHA-256 of the normalized UTF-8 URL and keep at most 20 per domain. Validate with the legacy supplement loader.
- Append 726 source-labeled benign URLs from 50 existing training domains. None are plain roots. No new domains were approved. The source labels are historical and do not establish current safety.
- Clone the shipped XGBoost parameters for both fits, preserving the original positive class weight, 55 feature columns, 400 trees, depth 6 and 0.75 cutoff. The control adds no rows. Its classifications differed from the shipped artifact on 54 of 135,053 historical holdout rows. Use the control to isolate the training change.
- Score the original external URLs offline with DNS unavailable and reputation unknown. Apply identical scanner rules. Keep the model and individual rows private.

Next, build an independently reviewed set of benign HTTP homepages and paths across more distinct domains. Reserve separate evaluation domains before selecting training examples. Measure HTTPS phishing detection separately in every trial.
