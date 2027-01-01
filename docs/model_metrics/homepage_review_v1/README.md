# HTTP homepage review queue

**Collection snapshot** — the original queues remain unlabeled. See [batch 001](#batch-001), [batch 002](#batch-002), [batch 003](#batch-003), [batch 004](#batch-004), [batch 005](#batch-005), [batch 006](#batch-006) and [batch 007](#batch-007) for subsequent decisions. The [previous candidate](../HTTP_COVERAGE_V1.md) included no plain HTTP homepages. This queue preserves original HTTP URLs from active Research Organization Registry records. Collection itself used offline records only.

## Coverage

Two runs produced byte-identical queues and aggregate reports. The queues contain 39,809 distinct registrable domains across 209 country or territory codes and nine organization categories. They include 7,943 apex hosts and 31,866 subdomains. There were 520 ambiguous shared domains removed.

| Pool | Domains | Country codes | Hipo matches | CISA matches |
| --- | ---: | ---: | ---: | ---: |
| Review | 31,872 | 206 | 767 | 11 |
| Reserved | 7,937 | 166 | 191 | 3 |
| First 500 of review | 500 | 149 | 125 | 4 |

The initial batch includes 126 apex hosts and 374 subdomains. Directory matches strengthen provenance only. All 39,809 records were unreviewed at collection.

The [repeat screen](registry_pool.json) includes both verified external datasets. It left 43,681 domains after project exclusions and 40,439 after removing 3,242 distinct matches across PhiUSIIL and PhreshPhish training metadata. The [earlier count](../source_audit_v1/registry_pool.json) predated the restored files. The stricter queue also excludes identifiable domains on unsupported source rows, malformed host labels, query or fragment delimiters, and domains shared by multiple eligible records. Grouping uses the bundled suffix list including private suffixes. Counts refer to source metadata, not geographic traffic or current ownership.

The [builder](../../../scripts/homepage_review.py) reserves approximately one fifth by hashing registrable domains before prioritizing any reviews. The reserved pool stays separate from training. It has no verified labels and cannot yet serve as a final benchmark. Its source is shared with the review pool. Future independent evaluations and prior private experiments still need overlap checks. PhreshPhish test data remains untouched.

## Batch 001

**21 of 500 approved for experimental use, 479 withheld.** See the [aggregate decisions and private file fingerprints](batch_001.json). This was an AI review by OpenAI Codex. The label is an assumption about an observed organizational URL for a controlled trial. No independent human sign-off, present safety certification or training run is implied.

The first 500 records in the hash-verified review queue matched active ROR entries. All were screened against the project and reserved domains. Of those, 478 also matched the organization ID, country and HTTP homepage host in [ROR v1.58](https://github.com/ror-community/ror-data/blob/main/v1.58-2024-12-11-ror-data.zip). The review compared the pinned directories below and retrieved official website statements ([Wikidata P856](https://www.wikidata.org/wiki/Property:P856)) for 225 linked entities. It excluded deprecated and ended statements. Directory sources may share upstream data.

199 records had enough secondary host evidence for public homepage checks. The other 301 received a records-only review. No scripts were executed. A candidate needed a permanent HTTP 301 or 308 upgrade directly to the same host's HTTPS root, successful HTML responses, consistent titles on repeat retrieval and an organization name matching the registry or local-language label in the title, heading or sampled text. The review held back ambiguous names, inconsistent directories, missing evidence, and redirects outside the policy. Limited HTML samples cannot rule out compromise or later ownership changes.

43 records reached repeat checking. Nine were inconclusive, 13 had unresolved identity evidence and 21 passed. Among approvals, 11 had Hipo and Wikidata support, one had Hipo alone and nine had Wikidata alone. All 21 passed the reviewed supplement loader with unique groups and no protected overlap. The original HTTP strings are retained. Only three are apex hosts and 15 are educational institutions. These examples cannot establish coverage for a diverse homepage trial.

Keep the private ledger, manifest and approved CSV together. Verify their hashes before reuse. Decision counts use the first applicable reason, so a held record may have multiple issues. Withholding does not imply maliciousness. Future batches should preserve the same standard while improving independent evidence for apex and non-education organizations.

## Batch 002

**42 approved for experimental use and 458 withheld.** [Decision counts and fingerprints](batch_002.json) cover positions 501–1,000 in the original queue. The AI review prioritized apex hosts and the three requested sectors within those positions. Of 292 distinct priority candidates, 27 passed. The rows below overlap because apex describes the host, while the remaining categories describe the organization.

| Category | Reviewed | Approved |
| --- | ---: | ---: |
| Apex | 183 | 18 |
| Business | 45 | 2 |
| Healthcare | 65 | 3 |
| Nonprofit | 76 | 12 |

All 500 received a records check. Of these, 468 matched the same ID, country and HTTP host in the 2024 registry. No candidate had a Hipo or CISA match. Wikidata supplied 186 direct entity matches and 313 further matches using [ROR ID](https://www.wikidata.org/wiki/Property:P6782). One multi-ID record remained unresolved. Website statements citing only ROR were insufficient. The 23 such records can appear under earlier exclusion reasons. Some citations trace to GRID, which shares history with ROR. Directory agreement alone does not establish independence or present safety.

The review attempted 360 public homepage checks and 91 repeat checks. It retained the batch 001 criteria for historical continuity, matching directory and homepage identities, permanent same-host HTTPS root upgrades and repeat checks. Approvals required cited website evidence and a full name match including documented local-language names. Held examples include unrelated content, temporary redirects, ambiguous organization names and records with insufficient evidence. They are not negative training labels.

The reviewed supplement loader accepted 21 rows from batch 001, 42 from batch 002 and 63 unique domains combined. The two review batches are disjoint from each other and the reserved queue. No model was trained. New approvals span 34 country codes and include only five businesses or healthcare organizations combined. Keep expanding these categories before assessing their performance.

## Batch 003

**51 retained for experimental use, 449 withheld.** [Counts and fingerprints](batch_003.json) cover positions 1,001–1,500. The 51 span 41 country codes and include 27 apex hosts, four companies and five healthcare organizations. No training ran. The supplement loader accepted these records alone. The batch 003 workspace lacked the first two private archives.

All 500 matched the original queue and cleared the protected and reserved domain checks. Of these, 477 matched the 2024 registry by organization ID, country and HTTP host. The review linked Wikidata through ROR IDs and checked non-deprecated website statements without end dates, host agreement and references. The registry-only evidence field describes the initial queue. Some subsequent citations trace to GRID or Wikipedia and may share upstream data.

Codex attempted 330 public homepage checks and repeated 59. Retained records required a permanent same-host HTTPS root upgrade, an HTML response with a stable title and a matching organization name in both samples. One repeat was inconclusive and seven more were withheld for identity or content uncertainty. Network errors count as insufficient evidence. Reads through the workspace proxy did not independently authenticate TLS certificates and repeated responses may be cached. These experimental assumptions do not certify site safety. Held records receive no label.

## Batch 004

**43 retained for experimental use, 457 withheld.** [Counts and fingerprints](batch_004.json) cover positions 1,501–2,000. The approvals span 30 country codes. Of 255 distinct priority candidates, 24 passed. Apex hosts overlap the sector rows.

| Category | Reviewed | Approved |
| --- | ---: | ---: |
| Apex | 135 | 15 |
| Business | 66 | 0 |
| Healthcare | 54 | 6 |
| Nonprofit | 57 | 7 |

No business passed. The most frequent reasons were an unconfirmed HTTPS page (15), unresolved identity (14) and redirects outside policy (11). Prioritize better identity evidence for businesses in the next review.

Codex checked all 500 records against project exclusions and the reserved pool. Of these, 474 matched the 2024 registry by ID, country and HTTP host. Hipo or CISA listings and Wikidata website statements supplied additional evidence. ROR-only citations were insufficient. GRID and ROR share some upstream data.

The review attempted 347 public homepage checks and 106 repeats. It required a direct permanent upgrade to the same host’s HTTPS root, a stable HTML title and a full registered name or documented alias in both samples. Ambiguous identities and failed checks stay unlabeled. Short repeat intervals and proxy caching limit these checks. No scripts ran on the pages. These AI-reviewed labels do not certify current safety.

The loader accepted batch 004 alone and 106 unique domains from batches 001, 002 and 004 together. Both earlier archives passed fingerprint checks. Across four reports, 157 of 2,000 passed, including 63 apex hosts. The batch 003 archive was unavailable here, so the four batches still need joint validation. No training ran.

## Batch 005

**27 retained for experimental use, 473 withheld.** [Counts and fingerprints](batch_005.json) cover positions 2,001–2,500. The approvals span 24 country codes. Codex reviewed businesses and apex hosts first within the original batch. The categories overlap.

| Category | Reviewed | Approved |
| --- | ---: | ---: |
| Business | 31 | 0 |
| Apex | 165 | 10 |
| Both | 14 | 0 |
| Either or both | 182 | 10 |

Seven businesses reached a second check. One repeat was inconclusive. The other six had stable titles but lacked an exact registered name or documented label in both samples. Several registry names include a country in parentheses. We kept those qualifiers and withheld all six. The next review should seek additional documented legal names for businesses.

All 500 passed the project and reserved domain exclusions. The 2024 registry matched 465 by organization ID, country and HTTP host. None had Hipo or CISA support in the original queue. The review checked Wikidata website statements for corroboration, excluding ROR-only citations. Some sources trace back to GRID and share history with ROR.

Of 500 records, 196 stopped at the records check. Codex attempted 304 public homepages and 79 repeats. Approvals required a direct permanent redirect to the same host’s HTTPS root, a stable HTML title and a full name or documented alias in both samples. One page had unrelated content despite matching the expected name. Two others had conflicting organization names. All three stayed unlabeled. Short repeat intervals and proxy caching limit these checks. The AI review does not establish current safety.

The loader accepted batch 005 alone and 133 distinct domains from batches 001, 002, 004 and 005 together. The five reports total 184 approvals out of 2,500, including 73 apex hosts. The batch 003 archive remains unavailable here. Joint validation across all five is pending. No training ran.

## Batch 006

**50 retained for experimental use, 450 withheld.** [Counts and fingerprints](batch_006.json) cover positions 2,501–3,000. The approvals span 38 country codes and include six healthcare organizations and ten nonprofits. Categories below overlap.

| Category | Reviewed | Approved |
| --- | ---: | ---: |
| Business | 68 | 2 |
| Apex | 147 | 14 |
| Both | 23 | 0 |
| Either or both | 192 | 16 |

The initial records review withheld 167. After two rounds of Cloud proxy errors, a private Kaggle CPU run rebuilt the remaining 333 from the pinned public registry. The job output matched its checksum. All 333 original URLs, registry IDs, names and directory flags matched the checkpoint. The review checked the additional legal names separately.

There were 84 repeat checks. Each approval required historical registry continuity, corroborating directory evidence, a permanent same-host HTTPS root upgrade, a stable HTML title and a full registered name or documented alias in both samples. Two of nine businesses reaching the repeat check passed using registry aliases. Six lacked matching names and one repeat was inconclusive. Three Global LEI Index records matched active entities and country codes, but two homepages redirected outside policy and one lacked a confirmed HTTPS page. One retained company disclosed insolvency proceedings. Its registered alias and identity matched both samples.

The 75 unconfirmed requests included 45 name resolution failures. All inconclusive records stay unlabeled. GRID and ROR can share upstream data. Short repeat intervals and caching limit the evidence. The AI review does not establish current site safety or financial health.

This batch finished after batch 007. The loader accepted 50 separately and 224 distinct domains across batches 001, 002, 004, 005, 006 and 007 together. The 51 batch 003 approvals still need their private archive for joint validation. No training ran.

## Batch 007

**41 retained for experimental use, 459 withheld.** [Counts and fingerprints](batch_007.json) cover positions 3,001–3,500. The 41 span 30 country codes, including ten nonprofits and six healthcare organizations.

| Category | Reviewed | Approved |
| --- | ---: | ---: |
| Business | 39 | 0 |
| Apex | 145 | 9 |
| Both | 12 | 0 |
| Either or both | 172 | 9 |

All 500 cleared project, reserved and earlier queue exclusions. The records review withheld 27 without historical continuity and one with ambiguous directory IDs. A private Kaggle CPU job rebuilt the other 472 records from pinned public ROR data. Their IDs, original URLs, names, aliases and directory flags matched the private checkpoint. The returned ZIP matched the job checksum.

The job checked Wikidata statements, attempted 317 public homepages and repeated 82 checks. Three businesses had additional aliases across both registry snapshots. Of nine businesses reaching a repeat check, eight lacked an exact full name or documented alias in both samples and one repeat was inconclusive. Country qualifiers stayed intact.

Codex required direct permanent upgrades to the same HTTPS host and root, stable titles and full name matches in both samples. The review withheld conflicting identities, ambiguous content and a case where only a non-root website statement had a citation. Inconclusive checks stay unlabeled. GRID and ROR can share upstream data. Repeated responses may be cached. These experimental assumptions do not certify current safety.

The loader accepted 41 individually and 174 unique domains across batches 001, 002, 004, 005 and 007. Batch 003 remains separate until its archive is recovered. No training ran.

## Resume a review

For batch 008, run this from the project root with the original private inputs. Use a fresh output directory outside the checkout.

```sh
python -m scripts.resume_homepage_review \
  ../homepage-data/final-a/review.jsonl ../homepage-data/batch-008 \
  --batch 8 --archives ../homepage-data/review500/batch-001-private.zip \
  ../homepage-data/review1000/batch-002-private.zip
```

The command verifies the review queue against the published SHA-256 before slicing positions 3,501–4,000. It checks the two ledgers, the individual CSVs and manifests, and the combined CSV and manifest by content inside the archives. It does not check unrelated ZIP members. Omit `--archives` to prepare new reviews without reusing previous approvals. Recover and verify both archives before reusing those approvals.

The private `candidates.jsonl` keeps the original one-based position. Companies and healthcare organizations come first, with apex hosts first within each priority group. Only aggregate counts and a fingerprint go to stdout. The command never visits sites or labels records. Follow the review process below and record decisions against the original positions. Increment the batch number only after completing the current batch.

## Review process

1. Use the next unreviewed 500 lines in the private review file. Each round takes one entry per country, sector, host type and evidence category before repeating a category. Sector uses the first non-funder type if present. Country is the registry location. The sample deliberately favors coverage over traffic representativeness.
2. Check the ROR identifier and original address against independent dated evidence. Hipo matches require the same HTTP homepage host and country. CISA matches require a US record and a listed registrable domain. Neither verifies present safety, organizational identity or the redirect destination. Resolve stale ownership, redirects and conflicting evidence separately. Leave uncertain rows out.
3. Record reviewer, evidence reference, date, label rationale and decision privately. Follow the [reviewed supplement contract](../REVIEWED_SUPPLEMENT_CONTRACT.md). Freeze independently reviewed evaluation domains before selecting training rows. Recheck exclusions and retain at most one approved URL per domain. Do not infer safety from a low model score.
4. Keep raw records, review decisions and both queues outside Git. Only aggregate counts and fingerprints are published. Institutional coverage does not establish performance on ordinary consumer sites.

## Reproduce

Verify both [protected CSVs](../../HANDOFF.md#pick-up-here). Use the [source audit environment and metadata export instructions](../source_audit_v1/README.md#reproduce-the-audit). Place these inputs in a private folder outside the checkout.

- Save [ROR v2.16](https://github.com/ror-community/ror-data/blob/main/v2.16-2026-11-19-ror-data.zip) as `ror.zip` (CC0).
- Use `phiusiil.zip` and all 56 `st-train-*.csv` metadata projections from the audit (Prasad and Chandra, Dalton et al., CC BY 4.0). No test shards are needed.
- Save [Hipo's university directory](https://raw.githubusercontent.com/Hipo/university-domains-list/94335f0f991e4e5ec75afc73dbf206536d598ee7/world_universities_and_domains.json) and [CISA's .gov directory](https://raw.githubusercontent.com/cisagov/dotgov-data/b03e9174af953ad21ce78f10f29856c6382f6195/current-full.csv) under their original filenames. The builder uses only the domain column of the CISA directory.

Run from the project root with a new output directory each time.

```sh
python -m scripts.restore_evaluations
python -m scripts.registry_pool --ror ../homepage-data/ror.zip --phiusiil ../homepage-data/phiusiil.zip --phreshphish ../homepage-data/st-train-*.csv
python -m scripts.homepage_review ../homepage-data ../homepage-data/new-review
```

Compare the printed hashes with the [aggregate report](summary.json) before using either file. The output contains private `review.jsonl` and `reserved.jsonl` files. Both deliberately omit labels.
