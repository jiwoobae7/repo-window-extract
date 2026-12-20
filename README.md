# repo-window-extract

Bounded-window repository extraction on GitHub Actions.

Each job handles one unique repository, including every entry linked to it
in the JSONL list. Live repositories are cloned at the current
default-branch HEAD with full history (single-branch, `--no-tags`; no
end-SHA truncation) and rows are filtered by author-date month. Deleted
repositories are fetched from their recorded Software Heritage vault
(git-bare tar) inside the job and extracted at the recorded head
revision. The clone/bundle is deleted before upload. Output rows cover
months `entry-24` through `entry+62`.

Outputs are split before upload:

- `pre/<anchor_id>.csv`: readable rows for months `entry-24..entry-1`.
- `pre/<anchor_id>.summary.json`: pre-entry counts and changed-file class
  counts for the frozen non-software rule.
- `post/<anchor_id>.csv.age`: age-encrypted rows for months
  `entry..entry+62`. Plaintext post-entry rows are not uploaded.
- `status.json`, `manifest.json`, `SHA256SUMS`: per-repo status and
  hashes, including git version, extraction hash, HEAD/snapshot
  identity, and canonical post-entry plaintext SHA-256 values so outputs
  can be compared without decrypting.

Current repository size is reported but never used to skip a repository.
A physical disk/file-size failure is recorded as `too_big_disk`, with
the repository name and size in `status.json`. A deleted repository with
no recorded archive snapshot fails as `swh_no_snapshot`; nothing is
substituted.

## Re-pilot

The re-pilot list is `repos/repilot.jsonl` (10 repositories: 8 live,
2 deleted/archive). Dispatch the `Window extract` workflow in `pilot`
mode with an age public recipient (`age1...`), either as the workflow
input or the `AGE_RECIPIENT` repository variable. No private key
belongs in this repository or workflow.

Artifacts are retained for 90 days and must be downloaded to durable
storage promptly after each batch, with `SHA256SUMS` verified.

## Batch guard

Batch mode is deliberately fail-closed. It requires:

- a non-pilot JSONL list committed to this repository;
- the exact SHA-256 of that locked list;
- `repilot_passed=true`;
- `k_approved=true`;
- a batch limit of at most 256 repositories.

The workflow uses only the built-in `GITHUB_TOKEN` for API calls. Do not
add a personal token. Matrix concurrency is capped at 20 and each job
has a 360-minute timeout. Live extraction is attempted twice; archive
vault jobs run once per dispatch (48h window, no swaps). Failures keep
a per-repo status artifact and are never substituted.
`post_plaintext_deletion.log` records post-entry plaintext handling by
hash only.

## Subject-only pass (approved 20 Dec 2026)

`subject_batch` mode re-fetches each repo at its recorded `head_sha`
exactly (never current HEAD; gone repos via the same SWH vault, with
`head_sha` equal to `swh_head_revision`), recomputes the V2 canonical
pre/post CSV hashes in-job, and compares them with the expected hashes
in the list. Only pass/fail booleans are recorded — no hash values, no
post-entry counts. On a full match it writes per-entry
`subjects_pre/<anchor>.csv.age` and `subjects_post/<anchor>.csv.age`
(columns `sha,month,subject`, subject truncated to 150 chars, author
window entry-24..entry+62, non-merge), BOTH age-encrypted; no plaintext
subject is uploaded, and the clone and temporary plaintext are deleted.
A hash mismatch fails the repo (`v2_hash_mismatch`) with no subject
files; an unfetchable recorded head fails as `head_sha_unavailable`
with no fallback. Disk failures are physical only (`too_big_disk`);
there are no size skips.

Subject list item (one JSON object per line, same base fields as the
batch list plus):

```json
{"repo_key": 123, "repo": "owner/name", "state": "live",
 "head_sha": "<recorded head, 40 lowercase hex>",
 "entries": [{"anchor_id": "a001", "entry_ym": "2020-06",
              "role": "control",
              "expected_pre_csv_sha256": "<original manifest pre_csv_sha256>",
              "expected_post_plaintext_csv_sha256": "<original manifest post_plaintext_csv_sha256>"}]}
```

Gone items additionally carry the usual `swh_*` fields. Dispatch:
`mode=subject_batch`, `list_path` = committed subject list,
`list_sha256` = its exact SHA-256, `subject_approved=true`,
`age_recipient` blank (the `AGE_RECIPIENT` repository variable, an
`age1pq...` recipient, is used; an explicit recipient is rejected),
`batch_offset`/`batch_limit` as for batch (limit at most 256).
Artifacts are named `subject-repo-<repo_key>-<list_sha256>` and
`subject-swh-repo-<repo_key>-<list_sha256>`.
