"""Minimal frozen configuration for filelevel_extract.py.

Only the values read by the frozen extractor are reproduced here.  The
file_level_extraction mapping is byte-for-byte equivalent as JSON data to
the source configuration, so extraction_hash() remains 8694afaf318ae5c5.
"""

CONFIG = {
    "bulk_flag": {
        "added_files_gte": 50,
        "gross_insertions_gte": 5000,
    },
    "file_level_extraction": {
        "added_files": "git log --raw rename detection on; count status A",
        "branch_rule": "default branch, single-branch clone; all-branches only where treated clone audit flags it, same rule both arms",
        "bulk_flag": "added_files>=50 or gross_insertions>=5000",
        "commit_universe": "non-merge commits reachable from HEAD",
        "date_rule": "author date month, author-local date as recorded",
        "gross_insertions": "git diff-tree --root -r --numstat --no-renames; sum insertions, binary=- counts 0",
        "joined_reextract": "required with identical code/config hash before matching covariates are finalised",
        "squash_regex_config": "squash_regex",
        "v2_explore": "added_files>=1 and gross_insertions>30",
        "version": "v2_filelevel_frozen_2026-12-17",
    },
    "squash_regex": "(\\(#\\d+\\)\\s*$|Merge pull request #\\d+|Squashed commit of the following)",
}
