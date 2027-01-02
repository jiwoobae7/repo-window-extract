#!/usr/bin/env python3
"""Job B: collect Message Batches results for an extended_batch run.

Runs in its own workflow job: no checkout of any project repository, no
clone, no decryption.  Input: the downloaded per-repo artifacts of one
extended_batch run: the batches-* artifacts, each holding one batches.json
(batch ids only, no ciphertext).
Output per repo: labels_<repo_key>.jsonl.age (custom_id, status, label,
conf, usage), age-encrypted to the same recipient.  The only plaintext is
collect_summary.json: totals over ALL repos (no per-repo counts) and the
list of custom_ids with no usable result (opaque hashes) for a targeted
resubmit.  A repo with any batch still processing is skipped entirely and
reported; rerun collect later, never resubmit.
"""
import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

AGE_RECIPIENT_RE = re.compile(r"^age1pq[0-9a-z]+$")
COLLECT_WINDOW_DAYS = 29


def parse_message(msg):
    """(status, label, conf) from a succeeded message; never defaults."""
    if getattr(msg, "stop_reason", None) == "refusal":
        return "refusal", "", ""
    text = next((b.text for b in msg.content if b.type == "text"), None)
    if text is None:
        return "parse_error", "", ""
    try:
        o = json.loads(text)
        label, conf = o["label"], float(o["conf"])
        if label not in ("explore", "non_explore") or not 0 <= conf <= 1:
            raise ValueError
    except Exception:
        return "parse_error", "", ""
    return "ok", label, conf


def usage_dict(msg):
    u = getattr(msg, "usage", None)
    return {k: int(getattr(u, k, 0) or 0) for k in
            ("input_tokens", "output_tokens", "cache_read_input_tokens",
             "cache_creation_input_tokens")}


def collect_repo(client, state, now):
    """Rows for one repo, one per custom_id (a repeated id is kept once and
    counted).  Refuses a duplicate batch id or a batch >= 29 days old."""
    ids = state["batch_ids"]
    if len(set(ids)) != len(ids):
        raise RuntimeError("duplicate batch id in state")
    rows, pending, seen, dup = [], [], set(), 0
    for bid in ids:
        b = client.messages.batches.retrieve(bid)
        created = b.created_at if isinstance(b.created_at, datetime) else \
            datetime.fromisoformat(str(b.created_at).replace("Z", "+00:00"))
        if now - created >= timedelta(days=COLLECT_WINDOW_DAYS):
            raise RuntimeError(f"batch {COLLECT_WINDOW_DAYS}+ days old")
        if b.processing_status != "ended":
            pending.append(bid)
    if pending:
        return None, pending, 0
    for bid in ids:
        for res in client.messages.batches.results(bid):
            if res.custom_id in seen:
                dup += 1
                continue
            seen.add(res.custom_id)
            rtype = res.result.type
            if rtype == "succeeded":
                st, label, conf = parse_message(res.result.message)
                rows.append({"custom_id": res.custom_id, "status": st,
                             "label": label, "conf": conf,
                             "usage": usage_dict(res.result.message)})
            else:
                rows.append({"custom_id": res.custom_id, "status": rtype,
                             "label": "", "conf": "", "usage": {}})
    return rows, [], dup


def seal(data, dest, recipient):
    plain = dest.with_name("." + dest.name + ".plain")
    try:
        plain.write_bytes(data)
        p = subprocess.run(["age", "-r", recipient, "-o", str(dest),
                            str(plain)], capture_output=True, timeout=600)
        if p.returncode != 0:
            raise RuntimeError("age failed")
    finally:
        if plain.exists():
            plain.unlink()


def main(argv=None, client=None, now=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--artifacts", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--age-recipient", required=True)
    args = ap.parse_args(argv)
    if not AGE_RECIPIENT_RE.match(args.age_recipient):
        sys.exit("valid age1pq recipient required")
    if client is None:
        import anthropic
        client = anthropic.Anthropic()
    now = now or datetime.now(timezone.utc)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    summary = {"repos_collected": 0, "repos_still_processing": 0,
               "status_counts": {}, "usage_by_model_call": {},
               "duplicate_results_dropped": 0, "resubmit_custom_ids": {}}
    seen_repos = set()
    for state_path in sorted(Path(args.artifacts).glob("*/batches.json")):
        state = json.loads(state_path.read_text())
        if state["repo_key"] in seen_repos:
            sys.exit(f"two batch states for repo {state['repo_key']}")
        seen_repos.add(state["repo_key"])
        rows, pending, dup = collect_repo(client, state, now)
        if rows is None:
            summary["repos_still_processing"] += 1
            continue
        seal("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows)
             .encode(), out / f"labels_{state['repo_key']}.jsonl.age",
             args.age_recipient)
        summary["repos_collected"] += 1
        summary["duplicate_results_dropped"] += dup
        bad = []
        for r in rows:
            sc = summary["status_counts"]
            sc[r["status"]] = sc.get(r["status"], 0) + 1
            call = r["custom_id"].split("-", 1)[0]
            u = summary["usage_by_model_call"].setdefault(
                f"{state['model']}|{call}", {"requests": 0})
            u["requests"] += 1
            for k, v in r["usage"].items():
                u[k] = u.get(k, 0) + v
            if r["status"] in ("errored", "expired", "canceled"):
                bad.append(r["custom_id"])
        if bad:
            summary["resubmit_custom_ids"][str(state["repo_key"])] = bad
    (out / "collect_summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps({k: summary[k] for k in
                      ("repos_collected", "repos_still_processing")}))
    return summary


if __name__ == "__main__":
    main()
