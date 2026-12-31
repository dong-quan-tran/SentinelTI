"""Check or restore the two local-only evaluation CSVs from a folder or ZIP."""

import argparse
import json
from hashlib import sha256
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from sentinelti.ml.train_candidates import PROTECTED_EXTERNAL_EVALUATIONS

ROOT = Path(__file__).resolve().parents[1]
MAX_BYTES = 64 * 1024 * 1024


def candidates(backup, target):
    """Find only files in the named evaluation folder, under any backup prefix."""
    suffix = target.parts[-2:]
    if backup.is_dir():
        for path in backup.rglob(target.name):
            if (
                path.parts[-2:] == suffix
                and path.is_file()
                and path.stat().st_size <= MAX_BYTES
            ):
                yield path.read_bytes()
        return
    with ZipFile(backup) as archive:
        for entry in archive.infolist():
            parts = entry.filename.replace("\\", "/").split("/")
            if tuple(parts[-2:]) == suffix and entry.file_size <= MAX_BYTES:
                # Never extract archive paths into the checkout.
                with archive.open(entry) as stream:
                    yield stream.read(MAX_BYTES + 1)


def restore(root, backup=None, *, apply=False):
    """Validate the complete pair before creating any missing file."""
    pending = {}
    status = {}
    for csv_path, manifest_path, field in PROTECTED_EXTERNAL_EVALUATIONS:
        target = root / csv_path
        expected = json.loads((root / manifest_path).read_text(encoding="utf-8-sig"))[
            field
        ]
        if target.is_symlink() or not target.resolve().is_relative_to(root.resolve()):
            raise ValueError(f"Refusing redirected destination: {csv_path}")
        if target.exists():
            if sha256(target.read_bytes()).hexdigest() != expected:
                raise ValueError(
                    f"Existing file differs from manifest, left untouched: {csv_path}"
                )
            status[csv_path] = "verified"
            continue
        status[csv_path] = "missing"
        if backup is not None:
            for data in candidates(backup, target):
                if sha256(data).hexdigest() == expected:
                    pending[target] = data
                    status[csv_path] = "verified in backup"
                    break
    missing = [name for name, state in status.items() if state == "missing"]
    if missing:
        raise ValueError("No verified copy for " + ", ".join(missing))
    if apply:
        created = []
        try:
            for target, data in pending.items():
                with target.open("xb") as output:
                    created.append(target)
                    output.write(data)
                if target.read_bytes() != data:
                    raise OSError(f"Restore verification failed for {target}")
                status[target.relative_to(root).as_posix()] = "restored and verified"
        except BaseException:
            for target in created:
                target.unlink(missing_ok=True)
            raise
    return status


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", nargs="?", type=Path, help="Experiment folder or ZIP")
    parser.add_argument(
        "--apply", action="store_true", help="Create missing CSVs after verification"
    )
    args = parser.parse_args()
    if args.apply and args.backup is None:
        parser.error("--apply requires a backup")
    try:
        result = restore(ROOT, args.backup, apply=args.apply)
    except (OSError, ValueError, BadZipFile, KeyError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
