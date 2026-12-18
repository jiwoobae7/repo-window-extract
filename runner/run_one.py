#!/usr/bin/env python3
"""Extract one repository for a bounded entry window.

One job handles one unique repository and every entry linked to it.  The
clone fetches the full default-branch history up to the end SHA
(``git fetch --no-tags origin <end_sha>``; no shallow fetch, decision
18 Dec 2026) and is deleted before exit.  Rows for months
entry-24..entry-1 are readable.  Rows for months
entry..entry+62 are encrypted with age immediately; plaintext post-entry
rows are never uploaded.  A canonical plaintext hash is recorded only so a
local reference extraction can be compared without decrypting.

Deleted repositories are not handled here: they stay local for Software
Heritage recovery.  Current size is reported but never used to skip a repo;
only a physical disk/file-size failure is recorded as too_big_disk.

Pilot full-reference mode (--pilot-full-reference, pilot entries only) also
makes a full clone, extracts it with the same frozen extractor, and compares
window vs full per commit over entry-24m..entry+62m.  Full-clone post-entry
rows are never written: only canonical hashes, difference counts/SHAs and
field names are reported (pre-entry differing values may be shown).  Local
reference mode likewise writes no post-entry plaintext; it records the hash
and a deletion/never-written log entry.
"""

import argparse
import calendar
import csv
import hashlib
import io
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "extractor"))
from filelevel_extract import extract_repo, extraction_hash  # noqa: E402

EXPECTED_EXTRACTION_HASH = "8694afaf318ae5c5"
AGE_RECIPIENT_RE = re.compile(r"^age1[0-9a-z]+$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ENTRY_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
GIT_ENV = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_OPTIONAL_LOCKS="0")

# Frozen non-software classification, 2026-12-18.  Order matters.
SOURCE_EXT = set("""py pyi js mjs cjs jsx ts tsx java kt kts scala groovy go rs
c h cc cpp cxx hpp hh cs rb php swift m mm sh bash zsh pl pm r jl lua hs ml
clj cljs ex exs erl hrl fs fsx vb d nim zig v sv proto thrift sql vue svelte
asm s f f90 f95 for pas ada dart sol move cairo""".split())
NONCODE_EXT = set("""md markdown rst adoc asciidoc txt text html htm xhtml css
scss sass less tex bib svg png jpg jpeg gif webp ico pdf""".split())
NONCODE_PATH = re.compile(r"(^|/)(docs?|documentation|website|site|content|blog)/", re.I)
NONCODE_NAME = re.compile(
    r"^(README|CHANGELOG|CONTRIBUTING|HISTORY|NEWS|LICENSE|LICENCE|NOTICE|AUTHORS)(\..*)?$",
    re.I)

ROW_FIELDS = [
    "anchor_id", "repo_key", "repo", "entry_ym", "sha", "author_date",
    "month", "author_email_sha256", "n_added", "insertions", "v2_explore",
    "bulk_flag", "squash_flag", "extraction_version", "extraction_hash",
]


class RunFailure(Exception):
    def __init__(self, reason, message, retryable=True):
        super().__init__(message)
        self.reason = reason
        self.retryable = retryable


def utcnow():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def add_months(ym, k):
    y, m = int(ym[:4]), int(ym[5:7])
    t = y * 12 + (m - 1) + k
    return f"{t // 12:04d}-{t % 12 + 1:02d}"


def month_set(start, end):
    out, cur = set(), start
    while cur <= end:
        out.add(cur)
        cur = add_months(cur, 1)
    return out


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def dir_bytes(path):
    total = 0
    for root, _, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
    return total


def classify_path(path):
    p = path.strip().strip('"')
    name = p.rsplit("/", 1)[-1]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name[1:] else ""
    if NONCODE_NAME.match(name):
        return "noncode"
    if ext in SOURCE_EXT:
        return "source"
    if ext in NONCODE_EXT or NONCODE_PATH.search(p):
        return "noncode"
    return "other"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect())


def api_get(url, token):
    """GET api.github.com; follow redirects manually, same host only."""
    for _ in range(5):
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "repo-window-extract/1.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with OPENER.open(req, timeout=60) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:300]
            if exc.code in (301, 302, 307, 308):
                loc = exc.headers.get("Location") or ""
                parsed = urllib.parse.urlparse(loc)
                if parsed.scheme == "https" and (parsed.hostname or "").lower() == "api.github.com":
                    url = loc
                    continue
                raise RunFailure("api_error", f"redirect off host: {loc!r}")
            if exc.code == 404:
                raise RunFailure("gone_local_swh_required",
                                 "GitHub API 404; deleted/private/renamed without redirect",
                                 retryable=False)
            if exc.code == 451:
                raise RunFailure("gone_local_swh_required",
                                 "GitHub API 451; local handling required",
                                 retryable=False)
            raise RunFailure("api_error", f"GitHub API HTTP {exc.code}: {body}")
        except (urllib.error.URLError, TimeoutError) as exc:
            raise RunFailure("api_error", f"GitHub API network error: {exc}")
    raise RunFailure("api_error", "GitHub API redirect loop")


def repo_api_url(repo, suffix=""):
    owner, name = repo.split("/", 1)
    return ("https://api.github.com/repos/"
            f"{urllib.parse.quote(owner, safe='')}/"
            f"{urllib.parse.quote(name, safe='')}{suffix}")


def run_command(args, timeout, file_size_limit=None):
    def preexec():
        if file_size_limit:
            resource.setrlimit(resource.RLIMIT_FSIZE,
                               (file_size_limit, file_size_limit))
    started = time.time()
    try:
        proc = subprocess.run(args, capture_output=True, text=True,
                              errors="replace", timeout=timeout, env=GIT_ENV,
                              preexec_fn=preexec if file_size_limit else None)
    except subprocess.TimeoutExpired as exc:
        raise RunFailure("timeout", f"command timed out after {timeout}s: {args[0]}")
    return proc, round(time.time() - started, 2)


def window_clone(repo, end_sha, dest, fetch_timeout):
    """Fetch full default-branch history to end_sha (no tags, no shallow).

    Disk guard is physical only: a 2 GiB reserve is kept free and the
    per-file size limit is free-minus-reserve at fetch start, so the cap
    tracks actual runner disk rather than any fixed repo-size limit.
    """
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    free = shutil.disk_usage(dest.parent).free
    reserve = 2 * 1024 ** 3
    if free <= reserve:
        raise RunFailure("too_big_disk",
                         f"only {free} bytes free before fetch; reserve {reserve}",
                         retryable=False)
    file_limit = free - reserve
    secs = 0.0
    try:
        for args in (["git", "init", "--quiet", str(dest)],
                     ["git", "-C", str(dest), "remote", "add", "origin",
                      f"https://github.com/{repo}.git"]):
            proc, elapsed = run_command(args, 120)
            secs += elapsed
            if proc.returncode != 0:
                raise RunFailure("fetch_error", proc.stderr[-500:])
        proc, elapsed = run_command(
            ["git", "-C", str(dest), "fetch", "--no-tags", "origin", end_sha],
            fetch_timeout, file_size_limit=file_limit)
        secs += elapsed
        if proc.returncode != 0:
            err = proc.stderr[-1000:]
            if ("File too large" in err or "No space left" in err
                    or "disk quota" in err.lower()):
                raise RunFailure(
                    "too_big_disk",
                    f"window fetch exceeded physical disk/file limit; "
                    f"free_before={free}; partial_bytes={dir_bytes(dest)}; {err}",
                    retryable=False)
            raise RunFailure("fetch_error", err)
        for args in (["git", "-C", str(dest), "symbolic-ref", "HEAD",
                      "refs/heads/window-extract"],
                     ["git", "-C", str(dest), "update-ref",
                      "refs/heads/window-extract", end_sha]):
            proc, elapsed = run_command(args, 120)
            secs += elapsed
            if proc.returncode != 0:
                raise RunFailure("fetch_error", proc.stderr[-500:])
        head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                              capture_output=True, text=True, env=GIT_ENV).stdout.strip()
        if head != end_sha:
            raise RunFailure("fetch_error", f"HEAD {head} != end SHA {end_sha}")
        return {"secs": round(secs, 2), "bytes": dir_bytes(dest),
                "head": head, "free_before": free}
    except BaseException as exc:
        exc.partial_bytes = dir_bytes(dest) if dest.exists() else 0
        exc.secs = round(secs, 2)
        raise


def full_clone(repo, dest, fetch_timeout):
    """Full clone (all history/branches/tags), pilot reference only.

    Same physical-only disk guard as window_clone: 2 GiB reserve,
    per-file limit = free-minus-reserve measured after the window clone
    has been deleted, so a multi-GiB pack is capped only by real runner
    disk, never by a fixed size threshold.
    """
    if dest.exists():
        shutil.rmtree(dest)
    free = shutil.disk_usage(dest.parent).free
    reserve = 2 * 1024 ** 3
    if free <= reserve:
        raise RunFailure("too_big_disk",
                         f"only {free} bytes free before full clone; reserve {reserve}",
                         retryable=False)
    started = time.time()
    try:
        proc, elapsed = run_command(
            ["git", "clone", "--no-checkout", f"https://github.com/{repo}.git",
             str(dest)], fetch_timeout, file_size_limit=free - reserve)
        if proc.returncode != 0:
            err = proc.stderr[-1000:]
            if ("File too large" in err or "No space left" in err
                    or "disk quota" in err.lower()):
                raise RunFailure(
                    "too_big_disk",
                    f"full clone exceeded physical disk/file limit; "
                    f"free_before={free}; partial_bytes={dir_bytes(dest)}; {err}",
                    retryable=False)
            raise RunFailure("fetch_error", err)
        head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"],
                              capture_output=True, text=True, env=GIT_ENV).stdout.strip()
        return {"secs": elapsed, "bytes": dir_bytes(dest), "head": head,
                "free_before": free}
    except BaseException as exc:
        exc.partial_bytes = dir_bytes(dest) if dest.exists() else 0
        exc.secs = round(time.time() - started, 2)
        raise


def compare_window_full(item, entry, window_records, full_records,
                        window_bytes, full_bytes):
    """Per-commit window-vs-full comparison, entry-24m..entry+62m.

    Post-entry differing values are never reported: counts, SHAs and field
    names only.  Pre-entry differing values are reported in full.
    """
    entry_ym = entry["entry_ym"]
    months = month_set(add_months(entry_ym, -24), add_months(entry_ym, 62))
    pre_months = month_set(add_months(entry_ym, -24), add_months(entry_ym, -1))
    def index(records):
        return {r["sha"]: r for r in records if r["month"] in months}
    win, full = index(window_records), index(full_records)
    only_window = sorted(set(win) - set(full))
    only_full = sorted(set(full) - set(win))
    diffs_pre, diffs_post = [], []
    for sha in sorted(set(win) & set(full)):
        fields = [f for f in ("n_added", "insertions", "v2_explore")
                  if int(win[sha][f]) != int(full[sha][f])]
        if not fields:
            continue
        if win[sha]["month"] in pre_months:
            diffs_pre.append({
                "sha": sha, "month": win[sha]["month"], "fields": fields,
                "window": {f: int(win[sha][f]) for f in fields},
                "full": {f: int(full[sha][f]) for f in fields}})
        else:
            diffs_post.append({"sha": sha, "month": win[sha]["month"],
                               "fields": fields})
    def split(shas, idx):
        return {"pre": sum(1 for x in shas if idx[x]["month"] in pre_months),
                "post": sum(1 for x in shas if idx[x]["month"] not in pre_months)}
    saved = full_bytes - window_bytes
    return {
        "anchor_id": entry["anchor_id"], "entry_ym": entry_ym,
        "window_months": [add_months(entry_ym, -24), add_months(entry_ym, 62)],
        "window_commits": len(win), "full_commits": len(full),
        "only_window_shas": only_window, "only_full_shas": only_full,
        "only_window_by_period": split(only_window, win),
        "only_full_by_period": split(only_full, full),
        "differing_commits_pre": diffs_pre,
        "differing_commits_post_hash_only": diffs_post,
        "differing_pre_count": len(diffs_pre),
        "differing_post_count": len(diffs_post),
        "identical": not (only_window or only_full or diffs_pre or diffs_post),
        "window_clone_bytes": window_bytes, "full_clone_bytes": full_bytes,
        "bytes_saved": saved,
        "bytes_saved_pct_of_full": (round(100.0 * saved / full_bytes, 2)
                                    if full_bytes else None),
    }


def nonsoftware_aggregates(clone, entries):
    """Pre-entry changed-file counts per entry (full history; root
    commits are real roots and counted, with excl-root counts alongside)."""
    result = {}
    windows = {}
    for entry in entries:
        anchor = entry["anchor_id"]
        windows[anchor] = month_set(add_months(entry["entry_ym"], -24),
                                    add_months(entry["entry_ym"], -1))
        result[anchor] = {
            "pre_commits": 0, "pre_root_commits": 0,
            "counts": {"noncode": 0, "source": 0, "other": 0},
            "counts_excl_root": {"noncode": 0, "source": 0, "other": 0},
        }
    fmt = "COMMIT%x09%H%x09%ad%x09%P"
    args = ["git", "--no-optional-locks", "-c", "core.fsmonitor=",
            "-c", "core.pager=cat", "-c", "diff.external=",
            "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0",
            "-C", str(clone), "log", "--no-merges", "--root",
            f"--format={fmt}", "--date=format:%Y-%m", "--raw", "-M", "HEAD"]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, errors="replace", env=GIT_ENV)
    active, is_root = [], False
    try:
        for line in proc.stdout:
            if line.startswith("COMMIT\t"):
                parts = line.rstrip("\n").split("\t")
                sha = parts[1] if len(parts) > 1 else ""
                month = parts[2] if len(parts) > 2 else ""
                is_root = len(parts) >= 4 and parts[3].strip() == ""
                active = []
                for anchor, window in windows.items():
                    if month in window:
                        active.append(anchor)
                        result[anchor]["pre_commits"] += 1
                        result[anchor]["pre_root_commits"] += int(is_root)
            elif active and line.startswith(":"):
                path = line.rstrip("\n").split("\t")[-1]
                if " => " in path:
                    path = path.split(" => ")[-1].strip("{}")
                cls = classify_path(path)
                for anchor in active:
                    result[anchor]["counts"][cls] += 1
                    if not is_root:
                        result[anchor]["counts_excl_root"][cls] += 1
        stderr = proc.stderr.read()
        proc.wait(timeout=1800)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise RunFailure("timeout", "non-software git log timed out")
    if proc.returncode != 0:
        raise RunFailure("extract_error", f"non-software git log: {stderr[-500:]}")
    for anchor, data in result.items():
        for suffix, counts in (("", data["counts"]),
                               ("_excl_root", data["counts_excl_root"])):
            total = sum(counts.values())
            data[f"changed_files{suffix}"] = total
            data[f"noncode_files{suffix}"] = counts["noncode"]
            data[f"source_files{suffix}"] = counts["source"]
            data[f"other_files{suffix}"] = counts["other"]
            if total == 0:
                data[f"noncode_share{suffix}"] = None
                data[f"source_share{suffix}"] = None
                data[f"verdict{suffix}"] = "indeterminate_no_changed_files"
            else:
                nc = counts["noncode"] / total
                src = counts["source"] / total
                data[f"noncode_share{suffix}"] = round(nc, 6)
                data[f"source_share{suffix}"] = round(src, 6)
                data[f"verdict{suffix}"] = (
                    "remove_nonsoftware" if nc >= 0.80 and src < 0.05 else "keep")
        del data["counts"], data["counts_excl_root"]
    return result


def canonical_csv_bytes(item, entry, records):
    rows = []
    for rec in records:
        rows.append({
            "anchor_id": entry["anchor_id"],
            "repo_key": item["repo_key"],
            "repo": item["repo"],
            "entry_ym": entry["entry_ym"],
            "sha": rec["sha"],
            "author_date": rec["author_date"],
            "month": rec["month"],
            "author_email_sha256": sha256_bytes(
                (rec.get("author_email") or "").encode()),
            "n_added": rec["n_added"],
            "insertions": rec["insertions"],
            "v2_explore": rec["v2_explore"],
            "bulk_flag": rec["bulk_flag"],
            "squash_flag": rec["squash_flag"],
            "extraction_version": rec["extraction_version"],
            "extraction_hash": rec["extraction_hash"],
        })
    rows.sort(key=lambda r: (r["author_date"], r["sha"]))
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=ROW_FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode(), rows


def validate_item(item):
    if not REPO_RE.match(str(item.get("repo", ""))):
        raise RunFailure("config_error", f"bad repo {item.get('repo')!r}", False)
    if not isinstance(item.get("repo_key"), int):
        raise RunFailure("config_error", "repo_key must be an integer", False)
    entries = item.get("entries")
    if not entries:
        raise RunFailure("config_error", "entries must be non-empty", False)
    seen = set()
    for entry in entries:
        if not ENTRY_RE.match(str(entry.get("entry_ym", ""))):
            raise RunFailure("config_error", f"bad entry_ym {entry}", False)
        anchor = str(entry.get("anchor_id", ""))
        if not re.match(r"^[A-Za-z0-9_.-]+$", anchor) or anchor in seen:
            raise RunFailure("config_error", f"bad/duplicate anchor_id {anchor!r}", False)
        seen.add(anchor)
    if extraction_hash() != EXPECTED_EXTRACTION_HASH:
        raise RunFailure("config_error",
                         f"extraction hash {extraction_hash()} != {EXPECTED_EXTRACTION_HASH}",
                         False)


def attempt_once(item, out, token, age_recipient, local_reference, fetch_timeout,
                 pilot_full_reference=False):
    validate_item(item)
    if item.get("state") != "live":
        raise RunFailure("local_swh_required",
                         f"state={item.get('state')!r}; deleted/SWH repos stay local",
                         retryable=False)
    if not local_reference and not AGE_RECIPIENT_RE.match(age_recipient or ""):
        raise RunFailure("encryption_error",
                         "valid age recipient required before cloning", False)
    if pilot_full_reference and not all(
            e.get("role") == "pilot" for e in item["entries"]):
        raise RunFailure("config_error",
                         "full-reference mode is pilot-only", False)

    entries = item["entries"]
    min_entry = min(e["entry_ym"] for e in entries)
    max_entry = max(e["entry_ym"] for e in entries)
    end_month = add_months(max_entry, 62)
    ey, em = int(end_month[:4]), int(end_month[5:7])
    until = f"{end_month}-{calendar.monthrange(ey, em)[1]:02d}T23:59:59Z"

    _, meta = api_get(repo_api_url(item["repo"]), token)
    if meta.get("id") != item["repo_key"]:
        raise RunFailure(
            "id_mismatch",
            f"API id {meta.get('id')} != repo_key {item['repo_key']} "
            f"for {item['repo']} (current {meta.get('full_name')})",
            retryable=False)
    current_repo = meta.get("full_name") or item["repo"]
    default_branch = meta.get("default_branch")
    if not default_branch:
        raise RunFailure("api_error", "default branch missing")
    query = urllib.parse.urlencode(
        {"sha": default_branch, "until": until, "per_page": 1})
    _, commits = api_get(repo_api_url(current_repo, f"/commits?{query}"), token)
    if not commits:
        raise RunFailure("no_end_commit",
                         f"no default-branch commit with committer date <= {until}",
                         retryable=False)
    end_sha = commits[0]["sha"]

    clone = out / "_clone"
    status = {
        "repo": item["repo"], "current_repo": current_repo,
        "repo_key": item["repo_key"], "default_branch": default_branch,
        "github_size_kb": meta.get("size"), "end_sha": end_sha,
        "end_committer_date": commits[0]["commit"]["committer"]["date"],
        "fetch_mode": "full_default_branch_history_no_tags",
        "union_window": [
            add_months(min_entry, -24), end_month],
    }
    try:
        info = window_clone(current_repo, end_sha, clone, fetch_timeout)
        status.update(fetch_secs=info["secs"], clone_bytes=info["bytes"],
                      free_bytes_before_fetch=info["free_before"])
        started = time.time()
        try:
            records = extract_repo(clone)
        except subprocess.TimeoutExpired:
            raise RunFailure("timeout", "frozen extractor timed out")
        except Exception as exc:
            raise RunFailure("extract_error", f"frozen extractor: {exc}")
        status["extract_secs"] = round(time.time() - started, 2)
        nonsoftware = nonsoftware_aggregates(clone, entries)
    finally:
        if clone.exists():
            shutil.rmtree(clone, ignore_errors=True)
    status["clone_deleted"] = not clone.exists()

    full_records, full_info = None, None
    if pilot_full_reference:
        # Sequential clones only: the window clone must be gone before the
        # full clone starts, so peak disk is one clone, not two.  This is
        # what gives giant repos (e.g. patternfly) headroom on the runner.
        if clone.exists():
            shutil.rmtree(clone, ignore_errors=True)
        status["clone_deleted"] = not clone.exists()
        status["window_clone_deleted_before_full"] = status["clone_deleted"]
        if clone.exists():
            raise RunFailure("extract_error",
                             "window clone could not be deleted before "
                             "full clone; refusing to hold two clones",
                             retryable=False)
        full_dir = out / "_full_clone"
        try:
            full_info = full_clone(current_repo, full_dir, fetch_timeout)
            started = time.time()
            try:
                full_records = extract_repo(full_dir)
            except subprocess.TimeoutExpired:
                raise RunFailure("timeout", "frozen extractor timed out (full)")
            except Exception as exc:
                raise RunFailure("extract_error", f"frozen extractor (full): {exc}")
            status.update(full_clone_bytes=full_info["bytes"],
                          full_fetch_secs=full_info["secs"],
                          full_head=full_info["head"],
                          free_bytes_before_full_clone=full_info["free_before"],
                          full_extract_secs=round(time.time() - started, 2))
        finally:
            if full_dir.exists():
                shutil.rmtree(full_dir, ignore_errors=True)
        status["full_clone_deleted"] = not full_dir.exists()

    pre_dir, post_dir = out / "pre", out / "post"
    pre_dir.mkdir(parents=True, exist_ok=True)
    post_dir.mkdir(parents=True, exist_ok=True)
    manifest_entries = []
    for entry in entries:
        anchor, entry_ym = entry["anchor_id"], entry["entry_ym"]
        pre_months = month_set(add_months(entry_ym, -24), add_months(entry_ym, -1))
        post_months = month_set(entry_ym, add_months(entry_ym, 62))
        pre_records = [r for r in records if r["month"] in pre_months]
        post_records = [r for r in records if r["month"] in post_months]
        pre_bytes, pre_rows = canonical_csv_bytes(item, entry, pre_records)
        post_bytes, _ = canonical_csv_bytes(item, entry, post_records)
        pre_path = pre_dir / f"{anchor}.csv"
        pre_path.write_bytes(pre_bytes)
        summary = {
            "anchor_id": anchor, "entry_ym": entry_ym,
            "role": entry.get("role", ""),
            "pre_commits": len(pre_rows),
            "pre_v2_explore": sum(int(r["v2_explore"]) for r in pre_rows),
            "pre_csv_sha256": sha256_bytes(pre_bytes),
            "nonsoftware": nonsoftware[anchor],
        }
        (pre_dir / f"{anchor}.summary.json").write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n")
        post_plain_hash = sha256_bytes(post_bytes)
        if local_reference:
            # Hash only: post-entry plaintext is never written locally.
            post_name, post_hash = f"{anchor}.csv.not_written", post_plain_hash
        else:
            plain = out / f".post_plain_{anchor}.csv"
            encrypted = post_dir / f"{anchor}.csv.age"
            try:
                plain.write_bytes(post_bytes)
                proc = subprocess.run(
                    ["age", "-r", age_recipient, "-o", str(encrypted), str(plain)],
                    capture_output=True, text=True, timeout=600)
                if proc.returncode != 0:
                    raise RunFailure("encryption_error",
                                     f"age failed: {proc.stderr[-500:]}", False)
            finally:
                if plain.exists():
                    plain.unlink()
            post_name, post_hash = encrypted.name, sha256_file(encrypted)
        entry_manifest = {
            "anchor_id": anchor, "entry_ym": entry_ym,
            "pre_file": f"pre/{pre_path.name}",
            "pre_csv_sha256": summary["pre_csv_sha256"],
            "post_file": f"post/{post_name}",
            "post_file_sha256": post_hash,
            "post_plaintext_csv_sha256": post_plain_hash,
            "post_encrypted": not local_reference,
        }
        if pilot_full_reference:
            full_pre = [r for r in full_records
                        if r["month"] in pre_months]
            full_post = [r for r in full_records
                         if r["month"] in post_months]
            entry_manifest["full_pre_plaintext_csv_sha256"] = sha256_bytes(
                canonical_csv_bytes(item, entry, full_pre)[0])
            entry_manifest["full_post_plaintext_csv_sha256"] = sha256_bytes(
                canonical_csv_bytes(item, entry, full_post)[0])
            entry_manifest["window_test"] = compare_window_full(
                item, entry, records, full_records,
                status["clone_bytes"], status["full_clone_bytes"])
        manifest_entries.append(entry_manifest)
    status["entries"] = manifest_entries
    return status


def write_checksums(out):
    lines = []
    for path in sorted(p for p in out.rglob("*") if p.is_file()):
        rel = path.relative_to(out).as_posix()
        if rel in ("SHA256SUMS",) or rel.startswith("_clone/"):
            continue
        lines.append(f"{sha256_file(path)}  {rel}")
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--item-json", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--list-sha256", default="")
    parser.add_argument("--age-recipient", default=os.environ.get("AGE_RECIPIENT", ""))
    parser.add_argument("--attempts", type=int, default=2)
    parser.add_argument("--fetch-timeout", type=int, default=7200)
    parser.add_argument("--local-reference", action="store_true",
                        help="local only: hash-only post comparison, no plaintext written")
    parser.add_argument("--pilot-full-reference", action="store_true",
                        help="pilot only: full clone + window-vs-full comparison")
    args = parser.parse_args()
    item = json.loads(args.item_json)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("GITHUB_TOKEN", "")
    status = {
        "repo": item.get("repo"), "repo_key": item.get("repo_key"),
        "state": "failed", "reason": "not_started", "attempts": 0,
        "list_sha256": args.list_sha256,
        "extraction_hash": extraction_hash(),
        "started_at": utcnow(), "clone_deleted": True,
        "post_encrypted": not args.local_reference,
    }
    last_error = None
    for attempt in range(1, max(1, args.attempts) + 1):
        status["attempts"] = attempt
        try:
            result = attempt_once(item, out, token, args.age_recipient,
                                  args.local_reference, args.fetch_timeout,
                                  pilot_full_reference=args.pilot_full_reference)
            status.update(result)
            status.update(state="success", reason="", error="")
            last_error = None
            break
        except RunFailure as exc:
            last_error = exc
            status.update(reason=exc.reason, error=str(exc)[:1000],
                          partial_clone_bytes=getattr(exc, "partial_bytes", None),
                          fetch_secs=getattr(exc, "secs", status.get("fetch_secs")))
            if not exc.retryable or attempt >= args.attempts:
                break
            time.sleep(10)
        except Exception as exc:  # status must survive unexpected failures
            last_error = exc
            status.update(reason="extract_error",
                          error=f"{type(exc).__name__}: {exc}"[:1000])
            if attempt >= args.attempts:
                break
            time.sleep(10)
        finally:
            for name in ("_clone", "_full_clone"):
                clone = out / name
                if clone.exists():
                    shutil.rmtree(clone, ignore_errors=True)
            status["clone_deleted"] = not (out / "_clone").exists()
            if args.pilot_full_reference:
                status["full_clone_deleted"] = not (out / "_full_clone").exists()
    status["pilot_full_reference"] = bool(args.pilot_full_reference)
    status["local_reference_hash_only"] = bool(args.local_reference)
    status["finished_at"] = utcnow()
    # Blinding log: post-entry plaintext handling, hashes only, no values.
    log_lines = [
        f"{status['finished_at']} repo={status.get('repo')} "
        f"repo_key={status.get('repo_key')} state={status.get('state')}",
        "post_entry_plaintext_written_to_artifact=false",
        ("local_reference: canonical post CSV held in memory only, "
         "sha256 recorded, plaintext never written"
         if args.local_reference else
         "encrypted: temporary plaintext deleted immediately after age "
         "encryption; only .age file retained"),
    ]
    for e in status.get("entries", []):
        log_lines.append(
            f"anchor={e['anchor_id']} post_plaintext_csv_sha256="
            f"{e['post_plaintext_csv_sha256']} post_file={e['post_file']}")
    (out / "post_plaintext_deletion.log").write_text("\n".join(log_lines) + "\n")
    if args.pilot_full_reference and status.get("entries"):
        (out / "window_test.json").write_text(json.dumps({
            "repo": status.get("repo"), "repo_key": status.get("repo_key"),
            "window_clone_bytes": status.get("clone_bytes"),
            "full_clone_bytes": status.get("full_clone_bytes"),
            "entries": [e.get("window_test") for e in status["entries"]],
        }, indent=2, sort_keys=True) + "\n")
    (out / "status.json").write_text(json.dumps(status, indent=2, sort_keys=True) + "\n")
    (out / "manifest.json").write_text(json.dumps({
        "repo": status.get("repo"), "repo_key": status.get("repo_key"),
        "state": status.get("state"), "reason": status.get("reason"),
        "list_sha256": args.list_sha256,
        "extraction_hash": status.get("extraction_hash"),
        "pilot_full_reference": status.get("pilot_full_reference", False),
        "entries": status.get("entries", []),
    }, indent=2, sort_keys=True) + "\n")
    write_checksums(out)
    print(json.dumps({k: status.get(k) for k in
                      ("repo", "repo_key", "state", "reason", "attempts",
                       "github_size_kb", "clone_bytes")}, sort_keys=True))
    return 0 if last_error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
