#!/usr/bin/env python3
import base64
import csv
import hashlib
import inspect
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "extractor"))
sys.path.insert(0, str(ROOT / "runner"))

from filelevel_extract import extract_repo, extraction_hash  # noqa: E402
from make_matrix import load_list  # noqa: E402
from run_one import (AGE_RECIPIENT_RE, RENAME_FLAGS, RunFailure,  # noqa: E402
                     add_months, canonical_csv_bytes, classify_path,
                     git_version, head_clone, head_sha_clone, month_set,
                     nonsoftware_aggregates, recipient_fingerprint,
                     subject_csv_bytes, subject_outputs, swh_clone,
                     swh_prepare, validate_subject_item, write_checksums)


def _git(repo, *args, date=None):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1",
               GIT_AUTHOR_NAME="Synthetic", GIT_AUTHOR_EMAIL="s@example.com",
               GIT_COMMITTER_NAME="Synthetic",
               GIT_COMMITTER_EMAIL="s@example.com")
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    proc = subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True, env=env)
    assert proc.returncode == 0, (args, proc.stderr)
    return proc.stdout.strip()


def _commit(repo, subject, date):
    _git(repo, "commit", "--allow-empty", "-m", subject, date=date)
    return _git(repo, "rev-parse", "HEAD")


def subject_tests():
    """Synthetic subject-only pass: recorded head, sealed pre+post,
    V2 hash pass/fail, no plaintext anywhere in the output tree."""
    # Under ROOT, not /tmp: the physical disk guard needs >2 GiB free.
    with tempfile.TemporaryDirectory(dir=ROOT,
                                     prefix=".subject-test-") as td:
        td = Path(td)
        src = td / "src"
        src.mkdir()
        _git(src, "init", "--quiet", "-b", "main")
        _git(src, "config", "uploadpack.allowAnySHA1InWant", "true")
        out_sha = _commit(src, "OUT OF WINDOW subject", "2018-05-15T12:00:00")
        pre_sha = _commit(src, "PRE " + "x" * 200, "2019-01-15T12:00:00")
        post_sha = _commit(src, "POST secret subject", "2020-07-15T12:00:00")
        _git(src, "checkout", "--quiet", "-b", "side", "HEAD~1")
        _commit(src, "side branch subject", "2020-07-20T12:00:00")
        _git(src, "checkout", "--quiet", "main")
        _git(src, "merge", "--quiet", "--no-ff", "-m",
             "MERGE secret subject", "side", date="2020-08-15T12:00:00")
        merge_sha = _git(src, "rev-parse", "HEAD")
        recorded = merge_sha

        entry = {"anchor_id": "a999", "entry_ym": "2020-06",
                 "role": "control"}
        item = {"repo": "synthetic/example", "repo_key": 999,
                "state": "live", "head_sha": recorded, "entries": [entry]}
        records = extract_repo(src)
        pre_recs = [r for r in records if r["month"] in
                    month_set("2018-06", "2020-05")]
        post_recs = [r for r in records if r["month"] in
                     month_set("2020-06", "2025-08")]
        entry["expected_pre_csv_sha256"] = hashlib.sha256(
            canonical_csv_bytes(item, entry, pre_recs)[0]).hexdigest()
        entry["expected_post_plaintext_csv_sha256"] = hashlib.sha256(
            canonical_csv_bytes(item, entry, post_recs)[0]).hexdigest()
        validate_subject_item(item)

        # Fake age: transforms bytes (base64) so plaintext absence is
        # checkable; asserts it is called with an age1pq recipient.
        fakebin = td / "bin"
        fakebin.mkdir()
        fake_age = fakebin / "age"
        fake_age.write_text(
            "#!/usr/bin/env python3\n"
            "import base64, sys\n"
            "a = sys.argv[1:]\n"
            "assert a[0] == '-r' and a[1].startswith('age1pq'), a\n"
            "assert a[2] == '-o', a\n"
            "data = open(a[4], 'rb').read()\n"
            "open(a[3], 'wb').write(b'FAKEAGE\\n' + base64.b64encode(data))\n")
        fake_age.chmod(0o755)
        old_path = os.environ["PATH"]
        os.environ["PATH"] = f"{fakebin}:{old_path}"
        try:
            out = td / "out"
            out.mkdir()
            entries, _ = subject_outputs(item, src, out, "age1pqexample")
            write_checksums(out)
        finally:
            os.environ["PATH"] = old_path
        assert entries[0]["pre_hash_match"] is True
        assert entries[0]["post_hash_match"] is True
        # No hash values, no post counts in the manifest entry.
        assert entry["expected_pre_csv_sha256"] not in json.dumps(entries)
        assert entry["expected_post_plaintext_csv_sha256"] not in \
            json.dumps(entries)
        assert not any("count" in k or "commits" in k for k in entries[0])

        def read_subjects(label):
            blob = (out / ("subjects_" + label) / "a999.csv.age").read_bytes()
            assert blob.startswith(b"FAKEAGE\n")
            text = base64.b64decode(blob.split(b"\n", 1)[1]).decode()
            return list(csv.DictReader(io.StringIO(text)))

        pre_rows, post_rows = read_subjects("pre"), read_subjects("post")
        assert [r["sha"] for r in pre_rows] == [pre_sha]
        assert pre_rows[0]["month"] == "2019-01"
        assert len(pre_rows[0]["subject"]) == 150  # truncated
        post_shas = {r["sha"] for r in post_rows}
        assert post_sha in post_shas
        assert merge_sha not in post_shas  # non-merge only
        assert out_sha not in {r["sha"] for r in pre_rows + post_rows}
        # No plaintext subject, and no plaintext file, anywhere in out/.
        for path in out.rglob("*"):
            if path.is_file():
                blob = path.read_bytes()
                for secret in (b"POST secret subject",
                               b"MERGE secret subject",
                               b"OUT OF WINDOW subject", b"PRE xxx"):
                    assert secret not in blob, (path, secret)
        sums = (out / "SHA256SUMS").read_text()
        assert "subjects_pre/a999.csv.age" in sums
        assert "subjects_post/a999.csv.age" in sums
        assert not list(out.glob(".subject_plain_*.csv"))

        # Hash mismatch: fail closed, pass/fail only, no subject files.
        bad = json.loads(json.dumps(item))
        bad["entries"][0]["expected_post_plaintext_csv_sha256"] = "0" * 64
        bad_out = td / "bad_out"
        bad_out.mkdir()
        os.environ["PATH"] = f"{fakebin}:{old_path}"
        try:
            subject_outputs(bad, src, bad_out, "age1pqexample")
            raise AssertionError("mismatch must raise")
        except RunFailure as exc:
            assert exc.reason == "v2_hash_mismatch" and not exc.retryable
            assert exc.subject_entries[0]["pre_hash_match"] is True
            assert exc.subject_entries[0]["post_hash_match"] is False
            assert "0" * 64 not in str(exc)
        finally:
            os.environ["PATH"] = old_path
        assert not list(bad_out.rglob("*.age"))

        # Recorded head fetched exactly, not current HEAD.
        later = _commit(src, "later current-head subject",
                        "2021-01-15T12:00:00")
        assert later != recorded
        dest = td / "clone"
        info = head_sha_clone("synthetic/example", recorded, dest, 120,
                              url=str(src))
        assert info["head"] == recorded
        assert _git(dest, "rev-parse", "HEAD") == recorded
        assert _git(dest, "log", "--format=%s", "HEAD").find(
            "later current-head") == -1

        # Validation fails closed.
        for mutate in (
                lambda i: i.pop("head_sha"),
                lambda i: i.update(head_sha="xyz"),
                lambda i: i["entries"][0].pop("expected_pre_csv_sha256"),
                lambda i: i.update(state="gone",
                                   swh_head_revision="a" * 40)):
            broken = json.loads(json.dumps(item))
            mutate(broken)
            try:
                validate_subject_item(broken)
                raise AssertionError("invalid subject item accepted")
            except RunFailure:
                pass

        # subject_csv_bytes: exact fields, 150-char truncation.
        data = subject_csv_bytes([{"sha": "b" * 40, "month": "2020-06",
                                   "subject": "y" * 300}])
        rows = list(csv.DictReader(io.StringIO(data.decode())))
        assert rows == [{"sha": "b" * 40, "month": "2020-06",
                         "subject": "y" * 150}]

        # Matrix: subject list validation and approval gate.
        lst = td / "subject.jsonl"
        lst.write_text(json.dumps(item) + "\n")
        digest = hashlib.sha256(lst.read_bytes()).hexdigest()
        loaded, _ = load_list(lst, subject=True)
        assert loaded[0]["head_sha"] == recorded
        for argv, ok in (
                (["--mode", "subject_batch", "--list", str(lst),
                  "--expected-sha256", digest], False),  # not approved
                (["--mode", "subject_batch", "--list", str(lst),
                  "--expected-sha256", digest,
                  "--subject-approved"], True),
                (["--mode", "subject_batch", "--list", str(lst),
                  "--subject-approved"], False)):  # no list hash
            proc = subprocess.run(
                [sys.executable, str(ROOT / "runner" / "make_matrix.py"),
                 *argv], cwd=ROOT, capture_output=True, text=True)
            assert (proc.returncode == 0) == ok, (argv, proc.stderr)
        broken_list = td / "broken.jsonl"
        no_head = json.loads(json.dumps(item))
        del no_head["head_sha"]
        broken_list.write_text(json.dumps(no_head) + "\n")
        try:
            load_list(broken_list, subject=True)
            raise AssertionError("subject list without head_sha accepted")
        except SystemExit:
            pass


def main():
    assert extraction_hash() == "3d06fcf75b58806f"
    extractor = ROOT / "extractor" / "filelevel_extract.py"
    assert hashlib.sha256(extractor.read_bytes()).hexdigest() == \
        "efbc35411322ce2019aa28480e2ae5960618a74187393239a24c3fcdfee05bfa"
    assert add_months("2020-09", -60) == "2015-09"
    assert add_months("2020-09", 62) == "2025-11"
    assert classify_path("docs/guide.py") == "source"
    assert classify_path("docs/guide.md") == "noncode"
    assert classify_path("config/settings.yaml") == "other"

    items, digest = load_list(ROOT / "repos" / "repilot.jsonl")
    assert len(items) == 10
    assert len({item["repo_key"] for item in items}) == 10
    assert sum(i["state"] == "live" for i in items) == 8
    assert sum(i["state"] == "gone" for i in items) == 2
    assert all(i["swh_snapshot"] and i["swh_head_revision"]
               for i in items if i["state"] == "gone")
    assert digest == "5c4d04d7d640378da2f27a1198cfcf95088708d13e9493317efd962508016f05"

    item = items[0]
    data, rows = canonical_csv_bytes(item, item["entries"][0], [{
        "sha": "a" * 40, "author_date": "2020-08-01", "month": "2020-08",
        "author_email": "person@example.com", "subject": "not exported",
        "n_added": 1, "insertions": 31, "v2_explore": 1,
        "bulk_flag": 0, "squash_flag": 0,
        "extraction_version": "v2_filelevel_frozen_2026-12-18",
        "extraction_hash": extraction_hash(),
    }])
    assert b"person@example.com" not in data
    assert b"not exported" not in data
    assert rows[0]["author_email_sha256"]

    # Legacy-normalised hash: only extraction version/hash rewritten.
    legacy_data, _ = canonical_csv_bytes(
        item, item["entries"][0], [{
            "sha": "a" * 40, "author_date": "2020-08-01", "month": "2020-08",
            "author_email": "person@example.com", "subject": "x",
            "n_added": 1, "insertions": 31, "v2_explore": 1,
            "bulk_flag": 0, "squash_flag": 0,
            "extraction_version": "v2_filelevel_frozen_2026-12-18",
            "extraction_hash": extraction_hash()}],
        normalize_extraction=("v2_filelevel_frozen_2026-12-17",
                              "8694afaf318ae5c5"))
    assert b"v2_filelevel_frozen_2026-12-17" in legacy_data
    assert b"8694afaf318ae5c5" in legacy_data
    assert git_version().startswith("git version")

    # Decisions 18 Dec 2026: no shallow fetch, no end-SHA truncation.
    # Live = current default-branch HEAD, single-branch, --no-tags, full
    # history, author-date filter.  Gone/SWH extracted on Actions via
    # the vault tar; no local batch extraction, no substitutes.
    runner_src = (ROOT / "runner" / "run_one.py").read_text()
    for banned in ("--shallow-since", "shallow_since", "end_sha",
                   "no_end_commit", "pilot_full_reference",
                   "local_swh_required", "window_clone", "full_clone"):
        assert banned not in runner_src, banned
    assert '"clone", "--no-checkout", "--single-branch", "--no-tags"' in runner_src
    assert '"--branch", default_branch' in runner_src
    assert "vault/git-bare/swh:1:snp:" in runner_src
    assert "swh_vault_pending" in runner_src
    assert "swh_no_snapshot" in runner_src
    assert "too_big_disk" in runner_src
    assert list(inspect.signature(head_clone).parameters) == \
        ["repo", "default_branch", "dest", "fetch_timeout"]
    assert list(inspect.signature(swh_clone).parameters) == \
        ["item", "dest", "fetch_timeout", "require_cooked"]
    assert AGE_RECIPIENT_RE.match("age1pqexample")
    assert not AGE_RECIPIENT_RE.match("age1example")
    assert recipient_fingerprint("age1pqexample")
    assert RENAME_FLAGS == "git -c diff.renameLimit=1000 log --raw -M50%"
    assert "swh_prepare" in runner_src
    assert "require_cooked" in runner_src
    assert list(inspect.signature(nonsoftware_aggregates).parameters) == \
        ["clone", "entries"]
    extractor_src = extractor.read_text()
    assert "'-M50%'" in extractor_src
    assert "diff.renameLimit=1000" in extractor_src
    assert "diff.renameLimit=1000" in runner_src  # non-software too

    workflow = (ROOT / ".github" / "workflows" / "extract.yml").read_text()
    assert workflow.count("df -h") >= 2
    for freed in ("/usr/share/dotnet", "/usr/local/lib/android", "/opt/ghc",
                  "/usr/local/.ghcup", "docker image prune"):
        assert freed in workflow, freed
    for required in ("max-parallel: 20", "max-parallel: 2",
                     "swh_prepare", "--swh-prepare-only",
                     "--require-cooked-swh", "timeout-minutes: 360",
                     "retention-days: 90", "secrets.GITHUB_TOKEN",
                     "df -h", "--attempts 2", "repos/repilot.jsonl",
                     "3d06fcf75b58806f", "--repilot-passed"):
        assert required in workflow, required
    # Only two secrets ever: the built-in token (2 jobs) and, from review
    # 151, ANTHROPIC_API_KEY, which may appear only in the extended_batch
    # label step (2 jobs) and only as that step's env.
    assert workflow.count("secrets.GITHUB_TOKEN") == 2
    assert workflow.count("secrets.ANTHROPIC_API_KEY") == 2
    assert workflow.count("secrets.") == 4
    for block in workflow.split("      - name: ")[1:]:
        if "secrets.ANTHROPIC_API_KEY" in block:
            assert block.startswith("Extended pass, one attempt"), block[:60]
            assert "inputs.mode == 'extended_batch'" in block

    # Batch guards must fail closed; pilot cap is 10 incl. gone/SWH.
    for argv in (["--mode", "batch", "--list", "repos/repilot.jsonl"],
                 ["--mode", "pilot", "--list", "repos/pilot.jsonl"]):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "runner" / "make_matrix.py"), *argv],
            cwd=ROOT, capture_output=True, text=True)
        assert proc.returncode != 0, argv
    proc = subprocess.run(
        [sys.executable, str(ROOT / "runner" / "make_matrix.py"),
         "--mode", "pilot", "--list", "repos/repilot.jsonl",
         "--limit", "10"],
        cwd=ROOT, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    summary = json.loads(proc.stdout)
    assert summary["batch_repos"] == 10 and summary["swh_repos"] == 2

    # Subject-only pass wiring (20 Dec 2026).
    assert "subject_batch" in workflow
    assert "--subject-batch" in workflow
    assert "--subject-approved" in workflow
    assert "subject-repo" in workflow and "subject-swh-repo" in workflow
    assert "head_sha_clone" in runner_src
    assert "v2_hash_mismatch" in runner_src
    assert "head_sha_unavailable" in runner_src
    subject_tests()
    print("ALL TESTS PASS")


if __name__ == "__main__":
    main()
