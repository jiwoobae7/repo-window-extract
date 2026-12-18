#!/usr/bin/env python3
import hashlib
import inspect
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "extractor"))
sys.path.insert(0, str(ROOT / "runner"))

from filelevel_extract import extraction_hash  # noqa: E402
from make_matrix import load_list  # noqa: E402
from run_one import (AGE_RECIPIENT_RE, RENAME_FLAGS, add_months,  # noqa: E402
                     canonical_csv_bytes, classify_path, git_version,
                     head_clone, nonsoftware_aggregates,
                     recipient_fingerprint, swh_clone, swh_prepare)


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
    assert workflow.count("secrets.") == workflow.count("secrets.GITHUB_TOKEN") == 2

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
    print("ALL TESTS PASS")


if __name__ == "__main__":
    main()
