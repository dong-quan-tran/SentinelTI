import json
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

import pytest

from scripts.restore_evaluations import PROTECTED_EXTERNAL_EVALUATIONS, restore


@pytest.fixture
def example(tmp_path):
    root = tmp_path / "repo"
    backup = tmp_path / "copy"
    for i, (path, manifest, key) in enumerate(PROTECTED_EXTERNAL_EVALUATIONS):
        data = f"url\r\nhttps://{i}.example.org/\r\n".encode()
        (backup / path).parent.mkdir(parents=True)
        (backup / path).write_bytes(data)
        (root / manifest).parent.mkdir(parents=True)
        (root / manifest).write_text(json.dumps({key: sha256(data).hexdigest()}))
    return root, backup, [row[0] for row in PROTECTED_EXTERNAL_EVALUATIONS]


@pytest.mark.parametrize("zipped", [False, True])
def test_exact_restore_and_repeat(example, zipped):
    root, backup, paths = example
    source = backup
    if zipped:
        source = backup.with_suffix(".zip")
        with ZipFile(source, "w") as archive:
            archive.writestr("../outside.txt", "ignored")
            for path in paths:
                archive.write(backup / path, "prefix/" + path)
    assert set(restore(root, source).values()) == {"verified in backup"}
    assert not any((root / p).exists() for p in paths)
    restore(root, source, apply=True)
    assert all((root / p).read_bytes() == (backup / p).read_bytes() for p in paths)
    assert set(restore(root).values()) == {"verified"}
    assert set(restore(root, source, apply=True).values()) == {"verified"}
    assert not (root.parent / "outside.txt").exists()


def test_no_partial_restore_on_hash_mismatch(example):
    root, backup, paths = example
    p = backup / paths[1]
    p.write_bytes(p.read_bytes().replace(b"\r\n", b"\n"))
    with pytest.raises(ValueError, match="No verified copy"):
        restore(root, backup, apply=True)
    assert not (root / paths[0]).exists()


def test_never_replace_existing_file(example):
    root, backup, paths = example
    target = root / paths[1]
    target.write_bytes(b"local work")
    with pytest.raises(ValueError, match="left untouched"):
        restore(root, backup, apply=True)
    assert target.read_bytes() == b"local work"
    assert not (root / paths[0]).exists()


def test_write_failure_rolls_back_only_new_files(example, monkeypatch):
    root, backup, paths = example
    original = Path.open

    def fail_second(path, mode="r", *args, **kwargs):
        if mode == "xb" and path == root / paths[1]:
            raise OSError("out of space")
        return original(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_second)
    with pytest.raises(OSError, match="out of space"):
        restore(root, backup, apply=True)
    assert not any((root / p).exists() for p in paths)


def test_check_lists_both_missing_inputs(example):
    root, _, paths = example
    with pytest.raises(ValueError) as error:
        restore(root)
    assert all(p in str(error.value) for p in paths)
