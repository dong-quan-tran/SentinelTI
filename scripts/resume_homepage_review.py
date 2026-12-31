"""Prepare a private, unlabeled homepage batch from the original pinned queue."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile

from scripts.homepage_review import METRICS, ROOT, digest, summary

REPORTS = METRICS / "homepage_review_v1"


def verify_archive(path, report):
    """Match contents by hash without extracting or relying on archive filenames."""
    expected = {
        report[key] for key in ("csv_sha256", "manifest_sha256", "ledger_sha256")
    }
    if "combined" in report:
        expected.update(
            report["combined"][key] for key in ("csv_sha256", "manifest_sha256")
        )
    with ZipFile(path) as archive:
        for member in archive.infolist():
            if not member.is_dir():
                with archive.open(member) as stream:
                    expected.discard(hashlib.file_digest(stream, "sha256").hexdigest())
    if expected:
        raise ValueError("Missing or changed private review evidence")


def prepare(queue, output, batch, archives=()):
    if output.resolve().is_relative_to(ROOT.resolve()):
        raise ValueError("Private output must be outside this checkout")
    pin = json.loads((REPORTS / "summary.json").read_text())["review"]
    payload = queue.read_bytes()
    if digest(payload) != pin["sha256"]:
        raise ValueError("Expected the original review queue")
    lines = payload.splitlines()
    start = (batch - 1) * 500
    if len(lines) != pin["domains"] or batch < 3 or start >= len(lines):
        raise ValueError("Invalid review batch or queue length")
    if archives and len(archives) != 2:
        raise ValueError("Supply both original archives")
    for index, path in enumerate(archives, 1):
        report = json.loads((REPORTS / f"batch_{index:03}.json").read_text())
        if report["queue_sha256"] != pin["sha256"]:
            raise ValueError("Prior review used another queue")
        verify_archive(path, report)

    rows = [json.loads(line) for line in lines[start : start + 500]]
    for position, row in enumerate(rows, start + 1):
        row["position"] = position
    # Stable order within each priority tier preserves the queue's diversity.
    rows.sort(
        key=lambda row: (
            row["sector"] not in {"company", "healthcare"},
            row["host_type"] != "apex",
        )
    )
    data = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows).encode()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    (output / "candidates.jsonl").write_bytes(data)
    return {
        "first_position": start + 1,
        "last_position": start + len(rows),
        "coverage": summary(rows),
        "candidates_sha256": digest(data),
        "first_two_archives_verified": bool(archives),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("queue", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--batch", type=int, required=True)
    parser.add_argument("--archives", type=Path, nargs=2, default=())
    args = parser.parse_args()
    print(
        json.dumps(
            prepare(args.queue, args.output, args.batch, args.archives), indent=2
        )
    )
