#!/usr/bin/env python3
"""Extract one repository for a bounded entry window, on GitHub Actions.

One job handles one unique repository and every entry linked to it.
Live repos: clone the current default-branch HEAD with full history
(single-branch, --no-tags; no end-SHA truncation, decision 18 Dec 2026)
and filter rows by author-date month.  Gone repos: fetch the recorded
Software Heritage vault git-bare tar inside this job (48h rule, no
swaps, no local extraction in the batch) and extract the recorded head
revision.  The clone/bundle is deleted before exit.  Rows for months
entry-24..entry-1 are readable.  Rows for months entry..entry+62 are
encrypted with age immediately; plaintext post-entry rows are never
uploaded.  Canonical plaintext hashes (current and legacy-normalised,
for the re-pilot comparison) are recorded so outputs can be compared
without decrypting.  The git version is recorded in status/manifest.

Current size is reported but never used to skip a repo; only a physical
disk/file-size failure is recorded as too_big_disk.  Local reference
mode (hash-only, no post-entry plaintext written) exists for tests and
reference comparison only; it is never a batch substitute.
"""

import argparse
import csv
import hashlib
import io
import json
import os
import re
import resource
import tarfile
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

EXPECTED_EXTRACTION_HASH = "3d06fcf75b58806f"
LEGACY_EXTRACTION_VERSION = "v2_filelevel_frozen_2026-12-17"
LEGACY_EXTRACTION_HASH = "8694afaf318ae5c5"
SWH_API = "https://archive.softwareheritage.org/api/1"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
AGE_RECIPIENT_RE = re.compile(r"^age1pq[0-9a-z]+$")
RENAME_FLAGS = "git -c diff.renameLimit=1000 log --raw -M50%"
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


def recipient_fingerprint(age_recipient):
    if not age_recipient:
        return None
    return hashlib.sha256(age_recipient.encode("utf-8")).hexdigest()


def git_version():
    try:
        proc = subprocess.run(["git", "--version"], capture_output=True,
                              text=True, timeout=30, env=GIT_ENV)
        return proc.stdout.strip() or proc.stderr.strip()
    except Exception as exc:  # recorded, never fatal by itself
        return f"unknown: {exc}"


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
                raise RunFailure("gone_no_redirect",
                                 "GitHub API 404; deleted/private/renamed without redirect",
                                 retryable=False)
            if exc.code == 451:
                raise RunFailure("gone_no_redirect",
                                 "GitHub API 451; unavailable",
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


def _disk_guard(dest):
    free = shutil.disk_usage(dest.parent).free
    reserve = 2 * 1024 ** 3
    if free <= reserve:
        raise RunFailure("too_big_disk",
                         f"only {free} bytes free before fetch; reserve {reserve}",
                         retryable=False)
    return free, free - reserve


def _head_sha(dest):
    return subprocess.run(
        ["git", "-c", "core.hooksPath=/dev/null", "-C", str(dest),
         "rev-parse", "HEAD"],
        capture_output=True, text=True, env=GIT_ENV).stdout.strip()



def swh_prepare(item):
    """Request/check one SWH vault without downloading or extracting."""
    snapshot = str(item.get("swh_snapshot") or "")
    if not HEX40_RE.match(snapshot):
        raise RunFailure("swh_no_snapshot",
                         "no recorded SWH snapshot; no substitute", False)
    vault_url = f"{SWH_API}/vault/git-bare/swh:1:snp:{snapshot}/"
    code, headers, info = _swh_http(vault_url)
    posted_at = None
    if code == 404 or (isinstance(info, dict) and
                       info.get("status") == "failed" and
                       item.get("swh_vault_retry_approved") is True):
        code, headers, info = _swh_http(vault_url, method="POST")
        posted_at = utcnow()
    if code not in (200, 201, 202) or not isinstance(info, dict):
        raise RunFailure("swh_api_error",
                         f"SWH vault HTTP {code}: {str(info)[:300]}")
    return {"swh_snapshot": snapshot,
            "swh_vault_status": info.get("status"),
            "swh_vault_posted_at": posted_at}

def head_clone(repo, default_branch, dest, fetch_timeout):
    """Clone current default-branch HEAD, full history, single-branch,
    --no-tags.  No end-SHA truncation: author-date filtering happens on
    extracted rows, exactly as a full clone + HEAD-only extraction.
    Disk guard is physical only (2 GiB reserve; per-file limit =
    free-minus-reserve), so the largest known repo (~49.3 GiB) is
    bounded only by real runner disk (~117 GiB); failures are recorded
    as too_big_disk by name/size, never size-skipped."""
    if dest.exists():
        shutil.rmtree(dest)
    free, file_limit = _disk_guard(dest)
    secs = 0.0
    try:
        proc, elapsed = run_command(
            ["git", "clone", "--no-checkout", "--single-branch", "--no-tags",
             "--branch", default_branch,
             f"https://github.com/{repo}.git", str(dest)],
            fetch_timeout, file_size_limit=file_limit)
        secs += elapsed
        if proc.returncode != 0:
            err = proc.stderr[-1000:]
            if ("File too large" in err or "No space left" in err
                    or "disk quota" in err.lower()):
                raise RunFailure(
                    "too_big_disk",
                    f"HEAD clone exceeded physical disk/file limit; "
                    f"free_before={free}; partial_bytes={dir_bytes(dest)}; {err}",
                    retryable=False)
            raise RunFailure("fetch_error", err)
        head = _head_sha(dest)
        if not HEX40_RE.match(head):
            raise RunFailure("fetch_error", f"bad HEAD after clone: {head!r}")
        return {"secs": round(secs, 2), "bytes": dir_bytes(dest),
                "head": head, "free_before": free}
    except BaseException as exc:
        exc.partial_bytes = dir_bytes(dest) if dest.exists() else 0
        exc.secs = round(secs, 2)
        raise


def _swh_http(url, method="GET", timeout=60):
    req = urllib.request.Request(
        url, method=method,
        headers={"User-Agent": "repo-window-extract/2.0 (SWH vault, Actions)"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            return resp.status, dict(resp.headers), \
                (json.loads(body) if body.strip() else {})
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        try:
            data = json.loads(body)
        except Exception:
            data = {"raw": body[:500]}
        return exc.code, dict(exc.headers), data
    except (urllib.error.URLError, TimeoutError) as exc:
        raise RunFailure("swh_api_error", f"SWH network error: {exc}")


def swh_clone(item, dest, fetch_timeout, require_cooked=False):
    """Fetch the recorded SWH vault git-bare tar inside this Actions job.

    Rules (18 Dec 2026): same 48h/no-swap rules as the local vault work,
    but extraction happens here, never locally in the batch.  GET first;
    POST (cook) only if no vault exists, or if the list entry carries
    swh_vault_retry_approved=true for a dated retry after a failure
    (retry-once-after-24h is a list decision, never automatic inside a
    job).  Polls within the job up to SWH_MAX_WAIT_SECONDS (default 5h,
    inside the 6h job limit); if still cooking, fails as
    swh_vault_pending for a later re-dispatch of the same list, which
    GETs again -- the 48h clock runs from the first POST, recorded in
    status.  No substitute repo/snapshot is ever used.  Tar is bounded
    only by physical runner disk (too_big_disk), deleted after unpack;
    HEAD is set to the recorded head revision before extraction."""
    snapshot = str(item.get("swh_snapshot") or "")
    head_revision = str(item.get("swh_head_revision") or "")
    if not HEX40_RE.match(snapshot) or not HEX40_RE.match(head_revision):
        raise RunFailure(
            "swh_no_snapshot",
            "gone repo has no recorded SWH snapshot/head revision; "
            "recorded as unrecovered, no substitute used",
            retryable=False)
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    free, file_limit = _disk_guard(dest)
    vault_url = f"{SWH_API}/vault/git-bare/swh:1:snp:{snapshot}/"
    max_wait = int(os.environ.get("SWH_MAX_WAIT_SECONDS", "18000"))
    started = time.time()
    posted_at = None
    try:
        code, headers, info = _swh_http(vault_url)
        if code == 404 or info.get("status") is None:
            code, headers, info = _swh_http(vault_url, method="POST")
            posted_at = utcnow()
        elif info.get("status") == "failed" and \
                item.get("swh_vault_retry_approved") is True:
            code, headers, info = _swh_http(vault_url, method="POST")
            posted_at = utcnow()
        while True:
            status = info.get("status")
            if status == "done":
                break
            if status == "failed":
                raise RunFailure(
                    "swh_vault_failed",
                    f"SWH vault failed: {info.get('progress_message')!r}; "
                    "retry once only after 24h via a dated retry list",
                    retryable=False)
            if code == 429:
                wait = min(int(headers.get("Retry-After") or 60), 900)
            elif code not in (200, 201, 202):
                raise RunFailure("swh_api_error",
                                 f"SWH vault HTTP {code}: {str(info)[:300]}")
            else:
                wait = 30
            if time.time() - started + wait > max_wait:
                raise RunFailure(
                    "swh_vault_pending",
                    f"SWH vault still {status!r} after "
                    f"{round(time.time() - started)}s in this job; "
                    "re-dispatch the same list within the 48h window",
                    retryable=False)
            time.sleep(wait)
            code, headers, info = _swh_http(vault_url)
        fetch_url = info.get("fetch_url") or (vault_url + "raw/")
        parsed = urllib.parse.urlparse(fetch_url)
        if parsed.scheme != "https" or \
                (parsed.hostname or "").lower() != "archive.softwareheritage.org":
            raise RunFailure("swh_api_error",
                             f"vault fetch_url off host: {fetch_url!r}",
                             retryable=False)
        tar_path = dest.parent / "_swh_vault.tar"
        download_bytes = 0
        try:
            req = urllib.request.Request(
                fetch_url,
                headers={"User-Agent": "repo-window-extract/2.0 (SWH vault, Actions)"})
            with urllib.request.urlopen(req, timeout=fetch_timeout) as resp, \
                    open(tar_path, "wb") as fh:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    download_bytes += len(chunk)
                    if download_bytes > file_limit:
                        raise RunFailure(
                            "too_big_disk",
                            f"SWH tar exceeded physical disk/file limit; "
                            f"free_before={free}; bytes>{file_limit}",
                            retryable=False)
                    fh.write(chunk)
            dest.mkdir(parents=True)
            with tarfile.open(tar_path) as tf:
                tf.extractall(dest, filter="data")
        finally:
            if tar_path.exists():
                tar_path.unlink()
        repo_path = dest
        if not (dest / "HEAD").exists():
            cands = [p.parent for p in dest.rglob("HEAD")
                     if (p.parent / "objects").exists()]
            if not cands:
                raise RunFailure("swh_extract_error",
                                 "bare repo not found in SWH tar",
                                 retryable=False)
            repo_path = cands[0]
        for args in (["git", "-c", "core.hooksPath=/dev/null", "-C",
                      str(repo_path), "update-ref",
                      "refs/heads/extract-head", head_revision],
                     ["git", "-c", "core.hooksPath=/dev/null", "-C",
                      str(repo_path), "symbolic-ref", "HEAD",
                      "refs/heads/extract-head"]):
            proc, _ = run_command(args, 120)
            if proc.returncode != 0:
                raise RunFailure("swh_extract_error",
                                 proc.stderr[-500:], retryable=False)
        head = _head_sha(repo_path)
        if head != head_revision:
            raise RunFailure("swh_extract_error",
                             f"HEAD {head} != recorded head {head_revision}",
                             retryable=False)
        return {"secs": round(time.time() - started, 2),
                "bytes": dir_bytes(dest), "head": head,
                "free_before": free, "repo_path": repo_path,
                "download_bytes": download_bytes,
                "vault_posted_at": posted_at,
                "vault_status": "done"}
    except BaseException as exc:
        exc.partial_bytes = dir_bytes(dest) if dest.exists() else 0
        exc.secs = round(time.time() - started, 2)
        raise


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
            "-c", "diff.renameLimit=1000",
            "-C", str(clone), "log", "--no-merges", "--root",
            f"--format={fmt}", "--date=format:%Y-%m", "--raw", "-M50%", "HEAD"]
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


def canonical_csv_bytes(item, entry, records, normalize_extraction=None):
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
            "extraction_version": (normalize_extraction[0]
                                   if normalize_extraction
                                   else rec["extraction_version"]),
            "extraction_hash": (normalize_extraction[1]
                                if normalize_extraction
                                else rec["extraction_hash"]),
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


def attempt_once(item, out, token, age_recipient, local_reference,
                 fetch_timeout):
    validate_item(item)
    if not local_reference and not AGE_RECIPIENT_RE.match(age_recipient or ""):
        raise RunFailure("encryption_error",
                         "valid age recipient required before cloning", False)
    entries = item["entries"]
    min_entry = min(e["entry_ym"] for e in entries)
    max_entry = max(e["entry_ym"] for e in entries)
    clone = out / "_clone"
    status = {
        "repo": item["repo"], "repo_key": item["repo_key"],
        "state_in_list": item.get("state"),
        "git_version": git_version(),
        "rename_flags": RENAME_FLAGS,
        "age_recipient_sha256": recipient_fingerprint(age_recipient),
        "extraction_hash": extraction_hash(),
        "union_window": [add_months(min_entry, -24),
                         add_months(max_entry, 62)],
    }
    repo_path = clone
    try:
        if item.get("state") == "live":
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
            status.update(current_repo=current_repo,
                          default_branch=default_branch,
                          github_size_kb=meta.get("size"),
                          source_mode="github_default_branch_head")
            info = head_clone(current_repo, default_branch, clone,
                              fetch_timeout)
        elif item.get("state") in ("gone", "local_swh"):
            # All extraction on Actions, including gone/SWH (18 Dec 2026).
            status.update(
                current_repo=item["repo"], github_size_kb=None,
                source_mode="swh_vault_actions",
                swh_origin=item.get("swh_origin"),
                swh_snapshot=item.get("swh_snapshot"),
                swh_branch=item.get("swh_branch"),
                swh_head_revision=item.get("swh_head_revision"),
                swh_last_snapshot_date=item.get("swh_last_snapshot_date"))
            info = swh_clone(item, clone, fetch_timeout,
                             require_cooked=bool(item.get("_require_cooked_swh")))
            repo_path = info.pop("repo_path")
            status.update(swh_download_bytes=info.pop("download_bytes"),
                          swh_vault_posted_at=info.pop("vault_posted_at"),
                          swh_vault_status=info.pop("vault_status"))
        else:
            raise RunFailure("config_error",
                             f"bad state {item.get('state')!r}", False)
        status.update(fetch_secs=info["secs"], clone_bytes=info["bytes"],
                      head_sha=info["head"],
                      free_bytes_before_fetch=info["free_before"],
                      fetch_mode=("single_branch_no_tags_full_history_head"
                                  if status["source_mode"].startswith("github")
                                  else "swh_vault_git_bare_tar"))
        started = time.time()
        try:
            records = extract_repo(repo_path)
        except subprocess.TimeoutExpired:
            raise RunFailure("timeout", "frozen extractor timed out")
        except Exception as exc:
            raise RunFailure("extract_error", f"frozen extractor: {exc}")
        status["extract_secs"] = round(time.time() - started, 2)
        nonsoftware = nonsoftware_aggregates(repo_path, entries)
    finally:
        if clone.exists():
            shutil.rmtree(clone, ignore_errors=True)
        tar_path = out / "_swh_vault.tar"
        if tar_path.exists():
            tar_path.unlink()
    status["clone_deleted"] = not clone.exists()

    pre_dir, post_dir = out / "pre", out / "post"
    pre_dir.mkdir(parents=True, exist_ok=True)
    post_dir.mkdir(parents=True, exist_ok=True)
    manifest_entries = []
    legacy = (LEGACY_EXTRACTION_VERSION, LEGACY_EXTRACTION_HASH)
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
        manifest_entries.append({
            "anchor_id": anchor, "entry_ym": entry_ym,
            "pre_file": f"pre/{pre_path.name}",
            "pre_csv_sha256": summary["pre_csv_sha256"],
            "pre_legacy_normalised_csv_sha256": sha256_bytes(
                canonical_csv_bytes(item, entry, pre_records,
                                    normalize_extraction=legacy)[0]),
            "post_file": f"post/{post_name}",
            "post_file_sha256": post_hash,
            "post_plaintext_csv_sha256": post_plain_hash,
            "post_legacy_normalised_csv_sha256": sha256_bytes(
                canonical_csv_bytes(item, entry, post_records,
                                    normalize_extraction=legacy)[0]),
            "post_encrypted": not local_reference,
        })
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
    parser.add_argument("--swh-prepare-only", action="store_true",
                        help="request/check SWH vault only; no download/extract")
    parser.add_argument("--require-cooked-swh", action="store_true",
                        help="batch: download only already-cooked SWH vaults")
    parser.add_argument("--local-reference", action="store_true",
                        help="local only: hash-only post comparison, no plaintext written")
    args = parser.parse_args()
    item = json.loads(args.item_json)
    if args.require_cooked_swh:
        item["_require_cooked_swh"] = True
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("GITHUB_TOKEN", "")
    status = {
        "repo": item.get("repo"), "repo_key": item.get("repo_key"),
        "state": "failed", "reason": "not_started", "attempts": 0,
        "list_sha256": args.list_sha256,
        "extraction_hash": extraction_hash(),
        "git_version": git_version(),
        "rename_flags": RENAME_FLAGS,
        "age_recipient_sha256": recipient_fingerprint(args.age_recipient),
        "started_at": utcnow(), "clone_deleted": True,
        "post_encrypted": not args.local_reference,
    }
    # SWH vault rules are time-based (48h window, retry once after 24h):
    # one attempt per dispatch, never an immediate in-job retry.
    last_error = None
    if args.swh_prepare_only:
        try:
            if item.get("state") not in ("gone", "local_swh"):
                raise RunFailure("config_error",
                                 "swh-prepare-only requires gone/SWH item", False)
            status.update(swh_prepare(item))
            status.update(state="success", reason="", error="", attempts=1)
        except RunFailure as exc:
            last_error = exc
            status.update(reason=exc.reason, error=str(exc)[:1000], attempts=1)
        status["finished_at"] = utcnow()
        (out / "status.json").write_text(
            json.dumps(status, indent=2, sort_keys=True) + "\n")
        (out / "manifest.json").write_text(json.dumps({
            "repo": status.get("repo"), "repo_key": status.get("repo_key"),
            "state": status.get("state"), "reason": status.get("reason"),
            "list_sha256": args.list_sha256,
            "extraction_hash": status.get("extraction_hash"),
            "git_version": status.get("git_version"),
            "rename_flags": status.get("rename_flags"),
            "age_recipient_sha256": status.get("age_recipient_sha256"),
            "swh_snapshot": status.get("swh_snapshot"),
            "swh_vault_status": status.get("swh_vault_status"),
            "entries": [],
        }, indent=2, sort_keys=True) + "\n")
        write_checksums(out)
        print(json.dumps({k: status.get(k) for k in
                          ("repo", "repo_key", "state", "reason",
                           "swh_vault_status")}, sort_keys=True))
        return 0 if last_error is None else 1
    attempts = 1 if item.get("state") in ("gone", "local_swh") \
        else max(1, args.attempts)
    last_error = None
    for attempt in range(1, attempts + 1):
        status["attempts"] = attempt
        try:
            result = attempt_once(item, out, token, args.age_recipient,
                                  args.local_reference, args.fetch_timeout)
            status.update(result)
            status.update(state="success", reason="", error="")
            last_error = None
            break
        except RunFailure as exc:
            last_error = exc
            status.update(reason=exc.reason, error=str(exc)[:1000],
                          partial_clone_bytes=getattr(exc, "partial_bytes", None),
                          fetch_secs=getattr(exc, "secs", status.get("fetch_secs")))
            if not exc.retryable or attempt >= attempts:
                break
            time.sleep(10)
        except Exception as exc:  # status must survive unexpected failures
            last_error = exc
            status.update(reason="extract_error",
                          error=f"{type(exc).__name__}: {exc}"[:1000])
            if attempt >= attempts:
                break
            time.sleep(10)
        finally:
            clone = out / "_clone"
            if clone.exists():
                shutil.rmtree(clone, ignore_errors=True)
            tar_path = out / "_swh_vault.tar"
            if tar_path.exists():
                tar_path.unlink()
            status["clone_deleted"] = not clone.exists()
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
    (out / "status.json").write_text(json.dumps(status, indent=2, sort_keys=True) + "\n")
    (out / "manifest.json").write_text(json.dumps({
        "repo": status.get("repo"), "repo_key": status.get("repo_key"),
        "state": status.get("state"), "reason": status.get("reason"),
        "list_sha256": args.list_sha256,
        "extraction_hash": status.get("extraction_hash"),
        "git_version": status.get("git_version"),
        "rename_flags": status.get("rename_flags"),
        "age_recipient_sha256": status.get("age_recipient_sha256"),
        "source_mode": status.get("source_mode"),
        "head_sha": status.get("head_sha"),
        "swh_snapshot": status.get("swh_snapshot"),
        "swh_last_snapshot_date": status.get("swh_last_snapshot_date"),
        "entries": status.get("entries", []),
    }, indent=2, sort_keys=True) + "\n")
    write_checksums(out)
    print(json.dumps({k: status.get(k) for k in
                      ("repo", "repo_key", "state", "reason", "attempts",
                       "github_size_kb", "clone_bytes")}, sort_keys=True))
    return 0 if last_error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
