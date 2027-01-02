#!/usr/bin/env python3
"""Validate a locked JSONL repo list and emit one Actions matrix batch."""

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ENTRY_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def fail(message):
    print(f"ERROR: {message}", file=sys.stderr)
    raise SystemExit(2)


def load_list(path, subject=False, metadata=False):
    raw = Path(path).read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    items = []
    for lineno, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            fail(f"{path}:{lineno}: invalid JSON: {exc}")
        if not REPO_RE.match(str(item.get("repo", ""))):
            fail(f"{path}:{lineno}: bad repo")
        if not isinstance(item.get("repo_key"), int):
            fail(f"{path}:{lineno}: repo_key must be integer")
        if item.get("state") not in ("live", "gone", "local_swh"):
            fail(f"{path}:{lineno}: state must be live/gone/local_swh")
        if item.get("state") in ("gone", "local_swh"):
            # Gone/SWH extraction runs on Actions (18 Dec 2026); the list
            # must carry the recorded SWH identity, or explicitly record
            # that none exists (runner then fails that repo as
            # swh_no_snapshot, no substitute).
            for field in ("swh_origin", "swh_snapshot", "swh_branch",
                          "swh_head_revision", "swh_last_snapshot_date"):
                if field not in item:
                    fail(f"{path}:{lineno}: gone repo missing {field}")
        entries = item.get("entries")
        if not entries:
            fail(f"{path}:{lineno}: entries must be non-empty")
        if metadata:
            # Appendix AF metadata pass (25 Dec 2026): recorded
            # head_sha fetched exactly; gone repos use the recorded
            # SWH snapshot/head revision and an already-cooked vault
            # only. A vault-retry approval must not ride along, or
            # the runner could be read as authorising a new cook.
            if not HEX40_RE.match(str(item.get("head_sha") or "")):
                fail(f"{path}:{lineno}: metadata item requires head_sha "
                     "(40 lowercase hex)")
            if item.get("state") in ("gone", "local_swh"):
                if str(item.get("swh_head_revision") or "") != item["head_sha"]:
                    fail(f"{path}:{lineno}: gone metadata head_sha must "
                         "equal swh_head_revision")
                if item.get("swh_vault_retry_approved") is True:
                    fail(f"{path}:{lineno}: metadata mode does not "
                         "authorise a new SWH vault cook")
        if subject:
            # Subject-only pass (20 Dec 2026): recorded head_sha fetched
            # exactly; per-entry expected V2 canonical hashes checked
            # in-job, pass/fail only.
            if not HEX40_RE.match(str(item.get("head_sha") or "")):
                fail(f"{path}:{lineno}: subject item requires head_sha "
                     "(40 lowercase hex)")
            if item.get("state") in ("gone", "local_swh") and \
                    str(item.get("swh_head_revision") or "") != item["head_sha"]:
                fail(f"{path}:{lineno}: gone subject head_sha must equal "
                     "swh_head_revision")
        anchors = set()
        for entry in entries:
            if not ENTRY_RE.match(str(entry.get("entry_ym", ""))):
                fail(f"{path}:{lineno}: bad entry_ym")
            anchor = str(entry.get("anchor_id", ""))
            if not re.match(r"^[A-Za-z0-9_.-]+$", anchor) or anchor in anchors:
                fail(f"{path}:{lineno}: bad/duplicate anchor_id")
            anchors.add(anchor)
            if metadata and "expected_nonsoftware" in entry:
                exp = entry["expected_nonsoftware"]
                if not isinstance(exp, dict) or set(exp) != {
                        "counts", "counts_excl_root", "verdict",
                        "verdict_excl_root", "pre_commits",
                        "pre_root_commits"}:
                    fail(f"{path}:{lineno}: entry {anchor} "
                         "expected_nonsoftware has wrong shape")
                for field in ("counts", "counts_excl_root"):
                    if not isinstance(exp[field], dict) or set(exp[field]) != {
                            "noncode", "source", "other"} or not all(
                                isinstance(v, int) and v >= 0
                                for v in exp[field].values()):
                        fail(f"{path}:{lineno}: entry {anchor} "
                             f"expected_nonsoftware.{field} has wrong shape")
            if subject:
                for field in ("expected_pre_csv_sha256",
                              "expected_post_plaintext_csv_sha256"):
                    if not SHA256_RE.match(str(entry.get(field) or "")):
                        fail(f"{path}:{lineno}: entry {anchor} requires "
                             f"{field} (64 lowercase hex)")
        items.append(item)
    keys = [item["repo_key"] for item in items]
    if len(keys) != len(set(keys)):
        fail("duplicate repo_key: one job per unique repo is required")
    return items, digest


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode",
                        choices=("pilot", "batch", "swh_prepare",
                                 "subject_batch", "metadata_batch",
                                 "extended_batch"),
                        required=True)
    parser.add_argument("--list", required=True)
    parser.add_argument("--expected-sha256", default="")
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int, default=256)
    parser.add_argument("--repilot-passed", action="store_true")
    parser.add_argument("--k-approved", action="store_true")
    parser.add_argument("--subject-approved", action="store_true",
                        help="subject_batch only: Jiwoo approved the "
                             "subject-only pass")
    parser.add_argument("--metadata-approved", action="store_true",
                        help="metadata_batch only: Appendix AF metadata "
                             "pass approved (LOG 2026-12-25)")
    parser.add_argument("--extended-approved", action="store_true",
                        help="extended_batch only: Jiwoo approved the locked "
                             "list sha256 and the frozen prompt (LOG)")
    args = parser.parse_args()

    if args.offset < 0 or not (1 <= args.limit <= 256):
        fail("offset must be >=0 and limit must be 1..256")
    items, digest = load_list(args.list, subject=args.mode in (
                                  "subject_batch", "extended_batch"),
                             metadata=args.mode == "metadata_batch")
    if args.expected_sha256 and args.expected_sha256.lower() != digest:
        fail(f"list SHA-256 mismatch: {digest} != {args.expected_sha256}")
    if args.mode == "pilot":
        if Path(args.list).as_posix() != "repos/repilot.jsonl":
            fail("pilot mode may only use repos/repilot.jsonl")
        if len(items) > 10:
            fail("pilot mode is capped at 10 repos")
    else:
        if not args.expected_sha256:
            fail("batch/swh_prepare/subject_batch/metadata_batch mode "
                 "requires --expected-sha256")
        if Path(args.list).as_posix() in ("repos/pilot.jsonl",
                                          "repos/repilot.jsonl"):
            fail("batch/swh_prepare/subject_batch/metadata_batch mode "
                 "may not use a pilot list")
        if args.mode == "batch":
            if not args.repilot_passed:
                fail("batch blocked: re-pilot not passed/approved")
            if not args.k_approved:
                fail("batch blocked: k/minimum not approved")
        if args.mode == "extended_batch" and not args.extended_approved:
            fail("extended_batch blocked: list/prompt not approved")
        if args.mode == "subject_batch" and not args.subject_approved:
            fail("subject_batch blocked: subject-only pass not approved")
        if args.mode == "metadata_batch" and not args.metadata_approved:
            fail("metadata_batch blocked: Appendix AF metadata pass "
                 "not approved")

    # All states run on Actions, gone/SWH included (18 Dec 2026).
    live = [item for item in items if item["state"] == "live"]
    swh = [item for item in items if item["state"] != "live"]
    batch = items[args.offset:args.offset + args.limit]
    if args.mode == "swh_prepare":
        batch = [item for item in batch if item["state"] != "live"]
    def matrix_for(rows):
        return {"include": [
            {"item_json": json.dumps(item, separators=(",", ":")),
             "repo_key": item["repo_key"], "repo": item["repo"]}
            for item in rows]}
    matrix = matrix_for(batch)
    live_matrix = matrix_for([i for i in batch if i["state"] == "live"])
    swh_matrix = matrix_for([i for i in batch if i["state"] != "live"])
    summary = {
        "mode": args.mode, "list": args.list, "list_sha256": digest,
        "total_repos": len(items), "live_repos": len(live),
        "swh_repos": len(swh), "offset": args.offset,
        "batch_repos": len(batch),
        "batch_live_repos": len(live_matrix["include"]),
        "batch_swh_repos": len(swh_matrix["include"]),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a") as fh:
            fh.write(f"matrix={json.dumps(matrix, separators=(',', ':'))}\n")
            fh.write(f"count={len(batch)}\n")
            fh.write(f"list_sha256={digest}\n")
            fh.write(f"swh_count={len(swh)}\n")
            fh.write(f"live_matrix={json.dumps(live_matrix, separators=(',', ':'))}\n")
            fh.write(f"live_count={len(live_matrix['include'])}\n")
            fh.write(f"swh_matrix={json.dumps(swh_matrix, separators=(',', ':'))}\n")
            fh.write(f"batch_swh_count={len(swh_matrix['include'])}\n")


if __name__ == "__main__":
    main()
