import json
from zipfile import ZipFile

import pytest

from scripts import resume_homepage_review as resume


@pytest.fixture
def queue(tmp_path, monkeypatch):
    monkeypatch.setattr(resume, "REPORTS", tmp_path)
    path = tmp_path / "review.jsonl"
    rows = [
        {
            "group": f"{i}.example.org",
            "country": "US",
            "evidence": "registry_only",
            "host_type": "apex" if i % 2 else "subdomain",
            "sector": {1002: "healthcare", 1003: "company"}.get(i, "education"),
            "review_status": "unreviewed",
        }
        for i in range(1, 1502)
    ]
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))
    pin = {"domains": len(rows), "sha256": resume.digest(path.read_bytes())}
    (tmp_path / "summary.json").write_text(json.dumps({"review": pin}))
    return path


def test_private_batch_preserves_membership(queue, tmp_path):
    output = tmp_path / "new"
    report = resume.prepare(queue, output, 3)
    data = (output / "candidates.jsonl").read_bytes()
    rows = [json.loads(line) for line in data.splitlines()]
    positions = [r["position"] for r in rows]
    assert positions[:3] == [1003, 1002, 1001]
    assert sorted(positions) == list(range(1001, 1501))
    assert all(r["review_status"] == "unreviewed" for r in rows)
    assert report["candidates_sha256"] == resume.digest(data)
    assert "example.org" not in json.dumps(report)
    assert not report["first_two_archives_verified"]
    with pytest.raises(FileExistsError):
        resume.prepare(queue, output, 3)
    assert resume.prepare(queue, tmp_path / "last", 4)["coverage"]["domains"] == 1


def test_reject_wrong_inputs(queue, tmp_path):
    out = tmp_path / "out"
    for batch in (2, 5):
        with pytest.raises(ValueError, match="Invalid"):
            resume.prepare(queue, out, batch)
    with pytest.raises(ValueError, match="outside"):
        resume.prepare(queue, resume.ROOT / "private", 3)
    queue.write_bytes(queue.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="original"):
        resume.prepare(queue, out, 3)
    assert not out.exists()


def test_archives_require_both_ledgers_and_combined_files(queue, tmp_path):
    archives = []
    for index in (1, 2):
        path = tmp_path / f"{index}.zip"
        archives.append(path)
        files = ["csv", "manifest", "ledger"]
        if index == 2:
            files.extend(["combined_csv", "combined_manifest"])
        with ZipFile(path, "w") as archive:
            for name in files:
                archive.writestr("nested/" + name, name)
        report = {name + "_sha256": resume.digest(name.encode()) for name in files[:3]}
        report["queue_sha256"] = resume.digest(queue.read_bytes())
        if index == 2:
            report["combined"] = {
                name.removeprefix("combined_") + "_sha256": resume.digest(name.encode())
                for name in files[3:]
            }
        (tmp_path / f"batch_{index:03}.json").write_text(json.dumps(report))
    assert resume.prepare(queue, tmp_path / "ok", 3, archives)[
        "first_two_archives_verified"
    ]
    with ZipFile(archives[1], "w") as archive:
        for name in files[:-1]:
            archive.writestr(name, name)
    with pytest.raises(ValueError, match="evidence"):
        resume.prepare(queue, tmp_path / "bad", 3, archives)
    assert not (tmp_path / "bad").exists()
