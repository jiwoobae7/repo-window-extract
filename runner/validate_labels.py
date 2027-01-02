#!/usr/bin/env python3
"""Labelling of a fixed commit list, for validation and comparison
(LOG 2026-12-31, 2027-01-02).

Two uses, same code:
  * the 30 hand-coded PRE-entry commits, both frozen models;
  * Muse's 8,000-commit old-label sample (pre AND post entry), Haiku only,
    for the new-vs-old comparison.

The model input is built exactly as in the extended pass: each repo is
cloned (bare, blobless; blobs are fetched by git as diff-tree needs them),
and extended.commit_records -> extended.ext_row -> extended.llm_input run on
the listed shas.  There is no GitHub API path, so no 300-file cap and no
lost rename source (report 2026-12-31_04, defect 7).

The commit list holds only (id, repo, sha): no group, V2 flag, hand code or
old label.  A repo that cannot be cloned, or a sha not in the clone, is
recorded with a status and skipped; nothing crashes the run.

Output: one JSON row per (id, model, call) with status, label, conf, usage
and the sha256 of the exact model input, age-encrypted.  Post-entry commits
are in the sample, so the output is always sealed.  The only plaintext is a
summary of counts (no ids).  Nothing here prints commit text.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import extended  # noqa: E402
from collect_labels import AGE_RECIPIENT_RE, parse_message, seal, \
    usage_dict  # noqa: E402

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
GIT_ENV = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0", GIT_NO_REPLACE_OBJECTS="1")
# Per-repo clone cap (report 2027-01-02_04): one slow repo is recorded
# clone_failed instead of eating the job's time budget.
CLONE_TIMEOUT = 600


def clone(repo, dest):
    subprocess.run(
        ["git", *extended.GIT_HARDENING, "clone", "--quiet", "--bare",
         "--filter=blob:none", f"https://github.com/{repo}.git", str(dest)],
        check=True, capture_output=True, timeout=CLONE_TIMEOUT, env=GIT_ENV)


def present(repo_path, shas):
    """Subset of shas that exist as commits in the clone."""
    out = subprocess.run(
        ["git", *extended.GIT_HARDENING, "-C", str(repo_path), "cat-file",
         "--batch-check"], input="".join(s + "\n" for s in shas).encode(),
        capture_output=True, timeout=extended.GIT_TIMEOUT, env=GIT_ENV)
    got = set()
    for line in out.stdout.decode().splitlines():
        p = line.split()
        if len(p) == 3 and p[1] == "commit":
            got.add(p[0])
    return got


def load_commits(path):
    rows, ids, keys = [], set(), set()
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        c = json.loads(line)
        cid, repo, sha = str(c["id"]), c["repo"], c["sha"]
        if not REPO_RE.match(repo) or not SHA_RE.match(sha):
            raise ValueError(f"bad repo or sha for id {cid}")
        if cid in ids or (repo, sha) in keys:
            raise ValueError(f"duplicate id or commit: {cid}")
        ids.add(cid)
        keys.add((repo, sha))
        rows.append({"id": cid, "repo": repo, "sha": sha})
    return rows


def repo_rows(repo, commits, workdir, psl, bot_hashes, clone_fn):
    """{id: ext_row or status string} for one repo's listed commits."""
    dest = Path(tempfile.mkdtemp(dir=workdir)) / "clone.git"
    try:
        clone_fn(repo, dest)
    except Exception:
        return {c["id"]: "clone_failed" for c in commits}
    try:
        have = present(dest, [c["sha"] for c in commits])
        todo = [c for c in commits if c["sha"] in have]
        out = {c["id"]: "commit_missing" for c in commits
               if c["sha"] not in have}
        if todo:
            try:
                meta, totals = extended.commit_records(
                    dest, [c["sha"] for c in todo], env=GIT_ENV)
            except Exception:
                out.update({c["id"]: "git_error" for c in todo})
                return out
            for c in todo:
                out[c["id"]] = extended.ext_row(
                    c["sha"], "", meta[c["sha"]], totals[c["sha"]], psl,
                    bot_hashes)
        return out
    finally:
        shutil.rmtree(dest.parent, ignore_errors=True)


T0 = time.time()


def progress(stage, done, total, **counts):
    """Counts and elapsed time only: never ids, repos, shas or text."""
    extra = " ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"[{time.strftime('%H:%M:%S', time.gmtime())}Z +{(time.time() - T0) / 60:.1f}m] "
          f"{stage} {done}/{total} {extra}".rstrip(), flush=True)


def label_one(client, model, prompt, text):
    params = extended.request_params(model, prompt, text)
    try:
        msg = client.messages.create(**params)
        st, label, conf = parse_message(msg)
        return st, label, conf, usage_dict(msg)
    except Exception as exc:
        return f"api_error:{type(exc).__name__}", "", "", {}


def main(argv=None, client=None, clone_fn=clone):
    ap = argparse.ArgumentParser()
    ap.add_argument("--commits", required=True)
    ap.add_argument("--commits-sha256", required=True)
    ap.add_argument("--prompt", default="config/label_prompt.txt")
    ap.add_argument("--prompt-sha256", required=True)
    ap.add_argument("--psl", default="config/public_suffix_list.dat")
    ap.add_argument("--psl-sha256", required=True)
    ap.add_argument("--frozen-bots", default="config/bots_frozen.txt")
    ap.add_argument("--frozen-bots-sha256", required=True)
    ap.add_argument("--models", required=True)
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--clone-workers", type=int, default=6)
    ap.add_argument("--age-recipient", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    if not AGE_RECIPIENT_RE.match(args.age_recipient):
        sys.exit("valid age1pq recipient required")
    for path, want in ((args.commits, args.commits_sha256),
                       (args.prompt, args.prompt_sha256)):
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != want:
            sys.exit(f"sha256 mismatch: {path}")
    prompt = Path(args.prompt).read_text()
    psl = extended.load_psl(args.psl, args.psl_sha256)
    bots = extended.load_bot_hashes(args.frozen_bots, args.frozen_bots_sha256)
    models = args.models.split(",")
    for m in models:
        if m not in extended.MODEL_SETTINGS:
            sys.exit(f"model not frozen: {m}")
    commits = load_commits(args.commits)
    if client is None:
        import anthropic
        client = anthropic.Anthropic()
    by_repo = {}
    for c in commits:
        by_repo.setdefault(c["repo"], []).append(c)
    rows, jobs = {}, []
    repos = sorted(by_repo)
    progress("clone", 0, len(repos))
    with tempfile.TemporaryDirectory() as work, \
            ThreadPoolExecutor(max_workers=max(1, args.clone_workers)) as ex:
        futs = [ex.submit(repo_rows, r, by_repo[r], work, psl, bots, clone_fn)
                for r in repos]
        bad = 0
        for n, f in enumerate(as_completed(futs), 1):
            part = f.result()
            bad += any(isinstance(v, str) for v in part.values())
            rows.update(part)
            progress("clone", n, len(repos), repos_with_problems=bad)
    for c in commits:
        r = rows[c["id"]]
        for model in models:
            for call in extended.CALLS:
                jobs.append((c["id"], model, call, r))

    def run(job):
        cid, model, call, r = job
        if isinstance(r, str):
            return {"id": cid, "model": model, "call": call, "status": r,
                    "label": "", "conf": "", "usage": {},
                    "llm_input_sha256": ""}
        text = extended.llm_input(r, call)
        st, label, conf, usage = label_one(client, model, prompt, text)
        return {"id": cid, "model": model, "call": call, "status": st,
                "label": label, "conf": conf, "usage": usage,
                "llm_input_sha256": extended.sha256_text(text),
                "bot_flag": r["bot_flag"]}

    lock, state = threading.Lock(), {"n": 0, "ok": 0}
    step = max(1, len(jobs) // 40)

    def run_counted(job):
        o = run(job)
        with lock:
            state["n"] += 1
            state["ok"] += o["status"] == "ok"
            if state["n"] % step == 0 or state["n"] == len(jobs):
                progress("label", state["n"], len(jobs), ok=state["ok"])
        return o

    progress("label", 0, len(jobs))
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        out = list(ex.map(run_counted, jobs))
    seal(("".join(json.dumps(o, sort_keys=True) + "\n" for o in out))
         .encode(), Path(args.out), args.age_recipient)
    summary = {"commits": len(commits), "rows": len(out), "status": {},
               "usage_by_model_call": {}}
    for o in out:
        summary["status"][o["status"]] = summary["status"].get(
            o["status"], 0) + 1
        u = summary["usage_by_model_call"].setdefault(
            f"{o['model']}|{o['call']}", {})
        for k, v in o["usage"].items():
            u[k] = u.get(k, 0) + v
    Path(args.out).with_suffix(".summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"rows": summary["rows"], "status": summary["status"]}))
    return summary


if __name__ == "__main__":
    main()
