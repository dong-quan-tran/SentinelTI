# HTTP homepage review queue

**Status** — collection only. No labels assigned or model fitted. The [previous candidate](../HTTP_COVERAGE_V1.md) included no plain HTTP homepages. This queue preserves original HTTP URLs from active Research Organization Registry records. No homepage was visited, resolved or scored.

## Coverage

Two runs produced byte-identical queues and aggregate reports. The queues contain 39,809 distinct registrable domains across 209 country or territory codes and nine organization categories. They include 7,943 apex hosts and 31,866 subdomains. There were 520 ambiguous shared domains removed.

| Pool | Domains | Country codes | Hipo matches | CISA matches |
| --- | ---: | ---: | ---: | ---: |
| Review | 31,872 | 206 | 767 | 11 |
| Reserved | 7,937 | 166 | 191 | 3 |
| First 500 of review | 500 | 149 | 125 | 4 |

The initial batch includes 126 apex hosts and 374 subdomains. Directory matches strengthen provenance only. All 39,809 records remain unreviewed.

The [repeat screen](registry_pool.json) includes both verified external datasets. It left 43,681 domains after project exclusions and 40,439 after removing 3,242 distinct matches across PhiUSIIL and PhreshPhish training metadata. The [earlier count](../source_audit_v1/registry_pool.json) predated the restored files. The stricter queue also excludes identifiable domains on unsupported source rows, malformed host labels, query or fragment delimiters, and domains shared by multiple eligible records. Grouping uses the bundled suffix list including private suffixes. Counts refer to source metadata, not geographic traffic or current ownership.

The [builder](../../../scripts/homepage_review.py) reserves approximately one fifth by hashing registrable domains before prioritizing any reviews. The reserved pool stays separate from training. It has no verified labels and cannot yet serve as a final benchmark. Its source is shared with the review pool. Future independent evaluations and prior private experiments still need overlap checks. PhreshPhish test data remains untouched.

## Review process

1. Start with the first 500 lines of the private review file. Each round takes one entry per country, sector, host type and evidence category before repeating a category. Sector uses the first non-funder type if present. Country is the registry location. The sample deliberately favors coverage over traffic representativeness.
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
