#!/usr/bin/env python3
"""Validation run (LOG 2026-12-31): label the 30 hand-coded PRE-entry
commits with each frozen model, synchronously, using the frozen prompt and
the same input builder as the extended pass.  The commit list holds only
(blind_id, repo, sha): no group, V2 flag or hand code.  Commit text is
fetched from the public GitHub API inside the job.  Output (plain, pre-entry
only): one row per (blind_id, model, call) with label, conf, status, usage.
Agreement with Jiwoo's codes is computed offline by Claude."""
import argparse
import hashlib
import json
import os
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import extended  # noqa: E402
from collect_labels import parse_message, usage_dict  # noqa: E402

STATUS = {"added": "A", "modified": "M", "removed": "D", "renamed": "R",
          "copied": "C", "changed": "T", "unchanged": "M"}


def fetch_commit(repo, sha, token):
    req = urllib.request.Request(
        f"https://api.github.com/repos/{repo}/commits/{sha}",
        headers={"Accept": "application/vnd.github+json",
                 **({"Authorization": f"Bearer {token}"} if token else {})})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def row_from_api(j):
    msg = j["commit"]["message"]
    subj, _, body = msg.partition("\n")
    body = extended.redact_emails(body)[:extended.BODY_CAP]
    paths = [f"{STATUS.get(f['status'], 'M')} {f['filename']}"
             for f in j.get("files", [])]
    return {"subject": extended.redact_emails(subj)[:extended.SUBJECT_CAP],
            "body_clean": extended.clean_body(body),
            "paths": "\n".join(paths[:extended.PATHS_CAP])}


def main(argv=None, client=None, fetch=fetch_commit):
    ap = argparse.ArgumentParser()
    ap.add_argument("--commits", default="config/validation_commits.jsonl")
    ap.add_argument("--prompt", default="config/label_prompt.txt")
    ap.add_argument("--prompt-sha256", required=True)
    ap.add_argument("--models", default="claude-haiku-5-5,claude-sonnet-5-5")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    raw = Path(args.prompt).read_bytes()
    if hashlib.sha256(raw).hexdigest() != args.prompt_sha256:
        sys.exit("prompt sha256 mismatch")
    prompt = raw.decode()
    models = args.models.split(",")
    for m in models:
        if m not in extended.MODEL_SETTINGS:
            sys.exit(f"model not frozen: {m}")
    if client is None:
        import anthropic
        client = anthropic.Anthropic()
    token = os.environ.get("GITHUB_TOKEN", "")
    out = []
    for line in Path(args.commits).read_text().splitlines():
        c = json.loads(line)
        row = row_from_api(fetch(c["repo"], c["sha"], token))
        for model in models:
            for call in ("full", "subj"):
                text = extended.llm_input(row, call)
                params = extended.request_params(model, prompt, text)
                try:
                    msg = client.messages.create(**params)
                    st, label, conf = parse_message(msg)
                    usage = usage_dict(msg)
                except Exception as exc:
                    st, label, conf, usage = (f"api_error:{type(exc).__name__}",
                                              "", "", {})
                out.append({"blind_id": c["blind_id"], "model": model,
                            "call": call, "status": st, "label": label,
                            "conf": conf, "usage": usage,
                            "llm_input_sha256": extended.sha256_text(text)})
    Path(args.out).write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({"rows": len(out), "ok": sum(r["status"] == "ok"
                                                   for r in out)}))


if __name__ == "__main__":
    main()
