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
from run_one import (add_months, canonical_csv_bytes, classify_path,  # noqa: E402
                     compare_window_full, nonsoftware_aggregates, window_clone)


def main():
    assert extraction_hash() == "8694afaf318ae5c5"
    extractor = ROOT / "extractor" / "filelevel_extract.py"
    assert hashlib.sha256(extractor.read_bytes()).hexdigest() == \
        "2c2e4b6d2d894ba8066532a203a935772df21bad4fbbd83f67ad49814f2d2ae3"
    assert add_months("2020-09", -60) == "2015-09"
    assert add_months("2020-09", 62) == "2025-11"
    assert classify_path("docs/guide.py") == "source"
    assert classify_path("docs/guide.md") == "noncode"
    assert classify_path("config/settings.yaml") == "other"

    items, digest = load_list(ROOT / "repos" / "pilot.jsonl")
    assert len(items) == 8
    assert len({item["repo_key"] for item in items}) == 8
    assert digest == hashlib.sha256(
        (ROOT / "repos" / "pilot.jsonl").read_bytes()).hexdigest()

    item = items[0]
    data, rows = canonical_csv_bytes(item, item["entries"][0], [{
        "sha": "a" * 40, "author_date": "2020-08-01", "month": "2020-08",
        "author_email": "person@example.com", "subject": "not exported",
        "n_added": 1, "insertions": 31, "v2_explore": 1,
        "bulk_flag": 0, "squash_flag": 0,
        "extraction_version": "v2_filelevel_frozen_2026-12-17",
        "extraction_hash": extraction_hash(),
    }])
    assert b"person@example.com" not in data
    assert b"not exported" not in data
    assert rows[0]["author_email_sha256"]

    # Window-vs-full: post-entry diffs report SHA/fields only, never values.
    def rec(sha, month, n, ins, v2):
        return {"sha": sha, "month": month, "n_added": n,
                "insertions": ins, "v2_explore": v2}
    entry = {"anchor_id": "p01", "entry_ym": "2020-09", "role": "pilot"}
    win = [rec("a"*40, "2020-08", 1, 40, 1), rec("b"*40, "2020-10", 0, 5, 0),
           rec("c"*40, "2020-10", 2, 90, 1)]
    full = [rec("a"*40, "2020-08", 1, 41, 1), rec("b"*40, "2020-10", 3, 99, 1),
            rec("d"*40, "2019-01", 0, 1, 0)]
    wt = compare_window_full(item, entry, win, full, 100, 400)
    assert wt["only_window_shas"] == ["c"*40]
    assert wt["only_full_shas"] == ["d"*40]
    assert wt["differing_pre_count"] == 1
    assert wt["differing_commits_pre"][0]["full"]["insertions"] == 41
    assert wt["differing_post_count"] == 1
    post = wt["differing_commits_post_hash_only"][0]
    assert set(post) == {"sha", "month", "fields"}, post
    assert wt["bytes_saved"] == 300 and wt["bytes_saved_pct_of_full"] == 75.0
    assert not wt["identical"]

    # Decision 18 Dec 2026: no shallow fetch.  Full default-branch history
    # to the end SHA; no boundary logic or status fields anywhere.
    runner_src = (ROOT / "runner" / "run_one.py").read_text()
    assert "--shallow-since" not in runner_src
    assert "shallow_since" not in runner_src
    assert "boundary" not in runner_src
    assert '"fetch", "--no-tags", "origin", end_sha' in runner_src
    assert list(inspect.signature(window_clone).parameters) == \
        ["repo", "end_sha", "dest", "fetch_timeout"]
    assert list(inspect.signature(nonsoftware_aggregates).parameters) == \
        ["clone", "entries"]
    assert "window_clone_deleted_before_full" in runner_src
    assert "free_bytes_before_full_clone" in runner_src

    workflow = (ROOT / ".github" / "workflows" / "extract.yml").read_text()
    assert workflow.count("df -h") >= 2
    for freed in ("/usr/share/dotnet", "/usr/local/lib/android", "/opt/ghc",
                  "/usr/local/.ghcup", "docker image prune"):
        assert freed in workflow, freed
    for required in ("max-parallel: 20", "timeout-minutes: 360",
                     "retention-days: 90", "secrets.GITHUB_TOKEN",
                     "df -h", "--attempts 2", "--pilot-full-reference",
                     "full-reference mode is pilot-only"):
        assert required in workflow, required
    assert workflow.count("secrets.") == 1

    # Batch guards must fail closed.
    proc = subprocess.run(
        [sys.executable, str(ROOT / "runner" / "make_matrix.py"),
         "--mode", "batch", "--list", "repos/pilot.jsonl"],
        cwd=ROOT, capture_output=True, text=True)
    assert proc.returncode != 0
    print("ALL TESTS PASS")


if __name__ == "__main__":
    main()
