"""Count possible HTTP root review candidates. No URL export or labeling."""

import argparse
import json
from pathlib import Path

from scripts.audit_url_sources import (
    METRICS,
    digest,
    parse,
    restricted_domains,
    source_rows,
)


def checked_rows(source, paths):
    report = json.loads((METRICS / "source_audit_v1" / f"{source}.json").read_text())
    paths = sorted(paths)
    if [digest(path.read_bytes()) for path in paths] != report["inputs_sha256"]:
        raise ValueError(f"{source}: inputs differ from the recorded audit")
    for path in paths:
        yield from source_rows(path, source)


def root_groups(rows):
    groups = set()
    for url, _ in rows:
        parsed = parse(url)
        if parsed:
            key, domain = parsed
            if key[0] == "http" and key[2:] == ("/", "", ""):
                groups.add(domain)
    return groups


def count_pool(registry, sources, blocked, missing):
    candidates = root_groups(registry) - blocked
    overlaps = {}
    excluded = set()
    for source, rows in sources.items():
        matches = set()
        for url, _ in rows:
            parsed = parse(url)
            if parsed and parsed[1] in candidates:
                matches.add(parsed[1])
        overlaps[source] = len(matches)
        excluded.update(matches)
    return {
        "purpose": "Preliminary coverage only. No labels or training approval.",
        "http_root_domains_after_project_exclusions": len(candidates),
        "overlap_by_source": overlaps,
        "distinct_overlapping_domains": len(excluded),
        "remaining_domains_before_review": len(candidates - excluded),
        "missing_protected_inputs": missing,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ror", required=True, type=Path)
    parser.add_argument("--phiusiil", required=True, type=Path)
    parser.add_argument("--phreshphish", required=True, type=Path, nargs="+")
    args = parser.parse_args()
    blocked, missing = restricted_domains()
    result = count_pool(
        checked_rows("ror", [args.ror]),
        {
            "phiusiil": checked_rows("phiusiil", [args.phiusiil]),
            "phreshphish": checked_rows("phreshphish", args.phreshphish),
        },
        blocked,
        missing,
    )
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
