# repo-window-extract

Bounded-history repository extraction on GitHub Actions.

Each job handles one unique repository, including every entry linked to it
in the JSONL list. It fetches the full default-branch history up to the
end SHA for month `entry+62` (`git fetch --no-tags origin <end_sha>`; no
shallow fetch), runs the frozen extractor in `extractor/`, and deletes
the clone. Output rows cover months `entry-24` through `entry+62`.

Outputs are split before upload:

- `pre/<anchor_id>.csv`: readable rows for months `entry-24..entry-1`.
- `pre/<anchor_id>.summary.json`: pre-entry counts and changed-file class
  counts for the frozen non-software rule.
- `post/<anchor_id>.csv.age`: age-encrypted rows for months
  `entry..entry+62`. Plaintext post-entry rows are not uploaded.
- `status.json`, `manifest.json`, `SHA256SUMS`: per-repo status and hashes.
  The manifest records the canonical post-entry plaintext SHA-256 so a
  local reference extraction can be compared without decrypting.

Deleted repositories are not processed here; they remain local for archive
recovery. Current repository size is reported but never used to skip a
repository. A physical disk/file-size failure is recorded as
`too_big_disk`, with the repository name and GitHub size in `status.json`.

## Pilot

The pilot list is `repos/pilot.jsonl` (8 repositories). Dispatch the
`Window extract` workflow in `pilot` mode with an age public recipient
(`age1...`), either as the workflow input or the `AGE_RECIPIENT` repository
variable. No private key belongs in this repository or workflow.

Artifacts are retained for 90 days and must be downloaded to durable
storage promptly after each batch, with `SHA256SUMS` verified.

## Batch guard

Batch mode is deliberately fail-closed. It requires:

- a non-pilot JSONL list committed to this repository;
- the exact SHA-256 of that locked list;
- `window_test_passed=true`;
- `k_approved=true`;
- a batch limit of at most 256 repositories.

The workflow uses only the built-in `GITHUB_TOKEN` for API calls. Do not
add a personal token. Matrix concurrency is capped at 20 and each job has
a 360-minute timeout. Extraction is attempted twice; failures keep a
per-repo status artifact and are never substituted.

Pilot mode also runs a full-clone reference (`pilot_full_reference`,
default true, pilot only): the history clone vs the full clone (all
branches/tags) are compared per commit over `entry-24..entry+62` in
`window_test.json` (counts, SHAs, bytes saved; post-entry differing
values are never written). The two clones are strictly sequential: the
history clone is deleted before the full clone starts, so peak disk is
one clone, and the workflow frees runner disk (toolchains, docker prune)
beforehand. The disk guard is physical only (2 GiB reserve; per-file
limit = free space minus reserve), never a fixed repo-size cap. Batch
mode rejects full-reference. `post_plaintext_deletion.log` records
post-entry plaintext handling by hash only.
