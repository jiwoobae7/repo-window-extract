"""Minimal frozen configuration for filelevel_extract.py.

Only the values read by the frozen extractor are reproduced here.
Re-frozen 18 Dec 2026, pre-outcomes, after the pilot: rename detection is
explicit (-M50%, diff.renameLimit=1000) instead of git-version implicit.
"""

CONFIG = {
    "bulk_flag": {
        "added_files_gte": 50,
        "gross_insertions_gte": 5000,
    },
    "file_level_extraction": {
        "added_files": "git -c diff.renameLimit=1000 log --raw -M50%; count status A",
        "branch_rule": "live: current default-branch HEAD, single-branch --no-tags clone, full history, author-date window filter; gone/SWH: recorded head revision from the SWH vault bare repo, extracted on Actions",
        "bulk_flag": "added_files>=50 or gross_insertions>=5000",
        "commit_universe": "non-merge commits reachable from HEAD",
        "date_rule": "author date month, author-local date as recorded",
        "gross_insertions": "git diff-tree --root -r --numstat --no-renames; sum insertions, binary=- counts 0",
        "joined_reextract": "required with identical code/config hash before matching covariates are finalised",
        "squash_regex_config": "squash_regex",
        "v2_explore": "added_files>=1 and gross_insertions>30",
        "version": "v2_filelevel_frozen_2026-12-18",
    },
    "squash_regex": "(\\(#\\d+\\)\\s*$|Merge pull request #\\d+|Squashed commit of the following)",
}
