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

Metadata pass (--metadata-batch, Appendix AF adopted 25 Dec 2026):
fetch the recorded head_sha exactly (live) or the recorded SWH
snapshot/head revision from an already-cooked vault only (gone; no
new vault cook POST is authorised by this mode), then emit, per
entry, only pre-entry metadata: first non-merge commit month before
entry (age), mapped-language changed-file occurrences by month over
entry-24..entry-1, and frozen non-software changed-file counts by
month over the same window. No commit rows, subjects, paths, or
post-entry values are written. Unknown first-commit month stays
null and is listed downstream as ineligible, never guessed.

Subject-only pass (--subject-batch, approved 20 Dec 2026): fetch the
recorded head_sha exactly (never current HEAD; gone repos via the same
SWH vault, whose head revision must equal head_sha), recompute the V2
canonical pre/post CSV hashes in-job and compare them with the expected
hashes carried in the list (pass/fail booleans only; no hash values, no
post-entry counts or values are recorded), and only on a full match
write per-entry subject files (sha, month, subject truncated to 150
chars; same author-date window entry-24..entry+62, non-merge) with
BOTH pre and post age-encrypted.  No plaintext subject is uploaded;
clone and temporary plaintext are deleted.  A hash mismatch fails the
repo and writes no subject files.  There is no local-reference variant:
a valid age1pq recipient is always required.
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
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SUBJECT_FIELDS = ["sha", "month", "subject"]
SUBJECT_MAX_CHARS = 150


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
        if require_cooked and info.get("status") != "done":
            # Cooked-only means exactly that: no POST, no polling for a
            # cook this job did not authorise. (This also fixes the
            # prior ignored require_cooked flag.)
            raise RunFailure(
                "swh_vault_not_cooked",
                f"SWH vault status {info.get('status')!r}; "
                "cooked-only mode does not POST a new cook",
                retryable=False)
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


# Frozen Appendix AF language map, 2026-12-25. Changed-file occurrences
# only. Ambiguous extensions are excluded from numerator and denominator
# and counted separately; unmapped paths are also counted separately.
# This map is part of the metadata-pass code hash and must not change
# after dispatch without a dated decision and a new list/code hash.
LANGUAGE_EXT = {
    "py": "Python", "pyi": "Python",
    "js": "JavaScript", "mjs": "JavaScript", "cjs": "JavaScript",
    "jsx": "JavaScript", "ts": "TypeScript", "tsx": "TypeScript",
    "java": "Java", "kt": "Kotlin", "kts": "Kotlin",
    "scala": "Scala", "groovy": "Groovy", "go": "Go", "rs": "Rust",
    "c": "C", "cc": "C++", "cpp": "C++", "cxx": "C++",
    "hpp": "C++", "hh": "C++", "cs": "C#", "rb": "Ruby",
    "php": "PHP", "swift": "Swift", "mm": "Objective-C++",
    "sh": "Shell", "bash": "Shell", "zsh": "Shell", "pm": "Perl",
    "r": "R", "jl": "Julia", "lua": "Lua", "hs": "Haskell",
    "ml": "OCaml", "clj": "Clojure", "cljs": "Clojure",
    "ex": "Elixir", "exs": "Elixir", "erl": "Erlang", "hrl": "Erlang",
    "fs": "F#", "fsx": "F#", "vb": "Visual Basic", "d": "D",
    "nim": "Nim", "zig": "Zig", "sv": "SystemVerilog",
    "proto": "Protocol Buffers", "thrift": "Thrift", "sql": "SQL",
    "vue": "Vue", "svelte": "Svelte", "asm": "Assembly",
    "s": "Assembly", "f": "Fortran", "f90": "Fortran",
    "f95": "Fortran", "for": "Fortran", "pas": "Pascal",
    "ada": "Ada", "dart": "Dart", "sol": "Solidity",
    "move": "Move", "cairo": "Cairo",
}
AMBIGUOUS_LANGUAGE_EXT = {"h", "m", "pl", "v", "ipynb"}
LANGUAGE_FILENAME = {
    "Dockerfile": "Dockerfile", "Makefile": "Makefile",
    "CMakeLists.txt": "CMake", "BUILD": "Bazel", "WORKSPACE": "Bazel",
    "Rakefile": "Ruby", "Gemfile": "Ruby",
}
METADATA_LANGUAGE_MAP_VERSION = "af_language_map_2026-12-25_v1"


def language_for_path(path):
    """Return (language_or_None, class) where class is mapped,
    ambiguous, or unmapped. Path parsing intentionally matches the
    frozen non-software stream."""
    p = path.strip().strip('"')
    name = p.rsplit("/", 1)[-1]
    if name in LANGUAGE_FILENAME:
        return LANGUAGE_FILENAME[name], "mapped"
    ext = name.rsplit(".", 1)[-1].lower() if "." in name[1:] else ""
    if ext in LANGUAGE_EXT:
        return LANGUAGE_EXT[ext], "mapped"
    if ext in AMBIGUOUS_LANGUAGE_EXT:
        return None, "ambiguous"
    return None, "unmapped"


def _month_index(ym):
    return int(ym[:4]) * 12 + int(ym[5:7])


def _nonsoftware_verdict(counts):
    total = sum(counts.values())
    if total == 0:
        return "indeterminate_no_changed_files", None, None
    nc = counts["noncode"] / total
    src = counts["source"] / total
    return ("remove_nonsoftware" if nc >= 0.80 and src < 0.05 else "keep",
            round(nc, 6), round(src, 6))


def metadata_aggregates(clone, entries):
    """Appendix AF pre-entry metadata per entry.

    One full-history non-merge git-log stream at the recorded head.
    Outputs are functions only of author months before each entry:
    first non-merge month before entry; language and non-software
    changed-file counts in entry-24..entry-1. Root commits count,
    with excl-root non-software counts alongside, matching the frozen
    extraction aggregate. If an entry carries expected_nonsoftware
    counts/verdict from its extraction summary, the recomputed main
    aggregate must reproduce them exactly or the repo fails.
    """
    result = {}
    windows = {}
    for entry in entries:
        anchor = entry["anchor_id"]
        windows[anchor] = month_set(add_months(entry["entry_ym"], -24),
                                    add_months(entry["entry_ym"], -1))
        result[anchor] = {
            "anchor_id": anchor,
            "entry_ym": entry["entry_ym"],
            "role": entry.get("role", ""),
            "first_nonmerge_commit_month_preentry": None,
            "age_months_at_entry": None,
            "pre_commits_24m": 0,
            "pre_root_commits_24m": 0,
            "commit_months_24m": [],
            "language_counts_by_month": {},
            "language_ambiguous_by_month": {},
            "language_unmapped_by_month": {},
            "nonsoftware_counts_by_month": {},
            "nonsoftware_counts_excl_root_by_month": {},
        }
    fmt = "COMMIT%x09%H%x09%ad%x09%P"
    args = ["git", "--no-optional-locks", "-c", "core.fsmonitor=",
            "-c", "core.pager=cat", "-c", "diff.external=",
            "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0",
            "-c", "diff.renameLimit=1000",
            "-C", str(clone), "log", "--no-merges", "--root",
            f"--format={fmt}", "--date=format:%Y-%m", "--raw", "-M50%",
            "HEAD"]
    proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True,
                            errors="replace", env=GIT_ENV)
    active, is_root, active_month = [], False, ""
    try:
        for line in proc.stdout:
            if line.startswith("COMMIT\t"):
                parts = line.rstrip("\n").split("\t")
                month = parts[2] if len(parts) > 2 else ""
                is_root = len(parts) >= 4 and parts[3].strip() == ""
                active, active_month = [], month
                if not ENTRY_RE.match(month):
                    continue
                for entry in entries:
                    anchor = entry["anchor_id"]
                    if month < entry["entry_ym"]:
                        first = result[anchor][
                            "first_nonmerge_commit_month_preentry"]
                        if first is None or month < first:
                            result[anchor][
                                "first_nonmerge_commit_month_preentry"] = month
                    if month in windows[anchor]:
                        active.append(anchor)
                        result[anchor]["pre_commits_24m"] += 1
                        if month not in result[anchor]["commit_months_24m"]:
                            result[anchor]["commit_months_24m"].append(month)
                        result[anchor]["pre_root_commits_24m"] += int(is_root)
            elif active and line.startswith(":"):
                path = line.rstrip("\n").split("\t")[-1]
                if " => " in path:
                    path = path.split(" => ")[-1].strip("{}")
                cls = classify_path(path)
                language, language_class = language_for_path(path)
                for anchor in active:
                    data = result[anchor]
                    ns = data["nonsoftware_counts_by_month"].setdefault(
                        active_month,
                        {"noncode": 0, "source": 0, "other": 0})
                    ns[cls] += 1
                    if not is_root:
                        nsx = data[
                            "nonsoftware_counts_excl_root_by_month"].setdefault(
                                active_month,
                                {"noncode": 0, "source": 0, "other": 0})
                        nsx[cls] += 1
                    if language_class == "mapped":
                        by_lang = data["language_counts_by_month"].setdefault(
                            active_month, {})
                        by_lang[language] = by_lang.get(language, 0) + 1
                    elif language_class == "ambiguous":
                        d = data["language_ambiguous_by_month"]
                        d[active_month] = d.get(active_month, 0) + 1
                    else:
                        d = data["language_unmapped_by_month"]
                        d[active_month] = d.get(active_month, 0) + 1
        stderr = proc.stderr.read()
        proc.wait(timeout=1800)
    except subprocess.TimeoutExpired:
        proc.kill()
        raise RunFailure("timeout", "metadata git log timed out")
    if proc.returncode != 0:
        raise RunFailure("extract_error",
                         f"metadata git log: {stderr[-500:]}")
    for entry in entries:
        anchor = entry["anchor_id"]
        data = result[anchor]
        first = data["first_nonmerge_commit_month_preentry"]
        if first is not None:
            data["age_months_at_entry"] = (
                _month_index(entry["entry_ym"]) - _month_index(first))
        data["commit_months_24m"] = sorted(data["commit_months_24m"])
        for field in ("language_counts_by_month",
                      "language_ambiguous_by_month",
                      "language_unmapped_by_month",
                      "nonsoftware_counts_by_month",
                      "nonsoftware_counts_excl_root_by_month"):
            data[field] = {m: data[field][m] for m in sorted(data[field])}
        for suffix, field in (
                ("", "nonsoftware_counts_by_month"),
                ("_excl_root", "nonsoftware_counts_excl_root_by_month")):
            counts = {"noncode": 0, "source": 0, "other": 0}
            for month_counts in data[field].values():
                for cls in counts:
                    counts[cls] += month_counts.get(cls, 0)
            verdict, nc_share, src_share = _nonsoftware_verdict(counts)
            data[f"nonsoftware_main_counts{suffix}"] = counts
            data[f"nonsoftware_main_changed_files{suffix}"] = sum(
                counts.values())
            data[f"nonsoftware_main_noncode_share{suffix}"] = nc_share
            data[f"nonsoftware_main_source_share{suffix}"] = src_share
            data[f"nonsoftware_main_verdict{suffix}"] = verdict
        expected = entry.get("expected_nonsoftware")
        if expected is not None:
            got = {
                "counts": data["nonsoftware_main_counts"],
                "counts_excl_root": data[
                    "nonsoftware_main_counts_excl_root"],
                "verdict": data["nonsoftware_main_verdict"],
                "verdict_excl_root": data[
                    "nonsoftware_main_verdict_excl_root"],
                "pre_commits": data["pre_commits_24m"],
                "pre_root_commits": data["pre_root_commits_24m"],
            }
            if got != expected:
                raise RunFailure(
                    "nonsoftware_mismatch",
                    f"entry {anchor}: metadata main non-software "
                    f"aggregate does not reproduce extraction summary; "
                    f"got {got!r}, expected {expected!r}",
                    retryable=False)
            data["nonsoftware_main_reproduces_extraction"] = True
        else:
            data["nonsoftware_main_reproduces_extraction"] = None
    return [result[entry["anchor_id"]] for entry in entries]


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


def validate_subject_item(item):
    """Subject list item: base fields plus the recorded head_sha and,
    per entry, the expected V2 canonical hashes from the original
    batch manifest (pre_csv_sha256 / post_plaintext_csv_sha256)."""
    validate_item(item)
    head_sha = str(item.get("head_sha") or "")
    if not HEX40_RE.match(head_sha):
        raise RunFailure("config_error",
                         "subject item requires recorded head_sha (40 hex)",
                         False)
    if item.get("state") in ("gone", "local_swh") and \
            str(item.get("swh_head_revision") or "") != head_sha:
        raise RunFailure(
            "config_error",
            "gone subject item head_sha must equal swh_head_revision", False)
    for entry in item["entries"]:
        for field in ("expected_pre_csv_sha256",
                      "expected_post_plaintext_csv_sha256"):
            if not SHA256_RE.match(str(entry.get(field) or "")):
                raise RunFailure(
                    "config_error",
                    f"entry {entry.get('anchor_id')} requires {field} "
                    "(64 lowercase hex)", False)


def head_sha_clone(repo, recorded_head_sha, dest, fetch_timeout, url=None):
    """Fetch exactly the recorded head_sha, full history, --no-tags.

    Never falls back to current HEAD: if the recorded commit is no
    longer fetchable (e.g. force-pushed away), the repo fails as
    head_sha_unavailable.  Disk guard is physical only, as head_clone.
    `url` exists for synthetic tests against a local remote."""
    if not HEX40_RE.match(recorded_head_sha or ""):
        raise RunFailure("config_error", "bad recorded head_sha", False)
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    free, file_limit = _disk_guard(dest)
    secs = 0.0
    try:
        proc, elapsed = run_command(
            ["git", "init", "--quiet", str(dest)], 120)
        secs += elapsed
        if proc.returncode != 0:
            raise RunFailure("fetch_error", proc.stderr[-1000:])
        proc, elapsed = run_command(
            ["git", "-c", "core.hooksPath=/dev/null", "-C", str(dest),
             "remote", "add", "origin",
             url or f"https://github.com/{repo}.git"], 120)
        secs += elapsed
        if proc.returncode != 0:
            raise RunFailure("fetch_error", proc.stderr[-1000:])
        proc, elapsed = run_command(
            ["git", "-c", "core.hooksPath=/dev/null", "-C", str(dest),
             "fetch", "--no-tags", "--no-write-fetch-head", "origin",
             recorded_head_sha],
            fetch_timeout, file_size_limit=file_limit)
        secs += elapsed
        if proc.returncode != 0:
            err = proc.stderr[-1000:]
            if ("File too large" in err or "No space left" in err
                    or "disk quota" in err.lower()):
                raise RunFailure(
                    "too_big_disk",
                    f"recorded-head fetch exceeded physical disk/file "
                    f"limit; free_before={free}; "
                    f"partial_bytes={dir_bytes(dest)}; {err}",
                    retryable=False)
            if ("not our ref" in err or "couldn't find remote ref" in err
                    or "unadvertised object" in err
                    or "Server does not allow request for unadvertised" in err):
                raise RunFailure(
                    "head_sha_unavailable",
                    "recorded head_sha not fetchable; no fallback to "
                    f"current HEAD; {err}", retryable=False)
            raise RunFailure("fetch_error", err)
        for args in (["git", "-c", "core.hooksPath=/dev/null", "-C",
                      str(dest), "update-ref", "refs/heads/extract-head",
                      recorded_head_sha],
                     ["git", "-c", "core.hooksPath=/dev/null", "-C",
                      str(dest), "symbolic-ref", "HEAD",
                      "refs/heads/extract-head"]):
            proc, elapsed = run_command(args, 120)
            secs += elapsed
            if proc.returncode != 0:
                raise RunFailure("fetch_error", proc.stderr[-500:],
                                 retryable=False)
        head = _head_sha(dest)
        if head != recorded_head_sha:
            raise RunFailure(
                "head_sha_unavailable",
                f"fetched HEAD {head} != recorded head_sha", retryable=False)
        return {"secs": round(secs, 2), "bytes": dir_bytes(dest),
                "head": head, "free_before": free}
    except BaseException as exc:
        exc.partial_bytes = dir_bytes(dest) if dest.exists() else 0
        exc.secs = round(secs, 2)
        raise


def subject_csv_bytes(records):
    """sha, month, subject (truncated to 150 chars), sorted by
    (month, sha).  Records are the frozen extractor's non-merge rows,
    already window-filtered by the caller."""
    rows = [{"sha": rec["sha"], "month": rec["month"],
             "subject": (rec.get("subject") or "")[:SUBJECT_MAX_CHARS]}
            for rec in records]
    rows.sort(key=lambda r: (r["month"], r["sha"]))
    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=SUBJECT_FIELDS,
                            lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode()


def _age_encrypt_bytes(data, encrypted, age_recipient, plain):
    try:
        plain.write_bytes(data)
        proc = subprocess.run(
            ["age", "-r", age_recipient, "-o", str(encrypted), str(plain)],
            capture_output=True, text=True, timeout=600)
        if proc.returncode != 0:
            raise RunFailure("encryption_error",
                             f"age failed: {proc.stderr[-500:]}", False)
    finally:
        if plain.exists():
            plain.unlink()
    if not encrypted.exists():
        raise RunFailure("encryption_error", "age produced no output", False)


def verify_v2_hashes(item, records):
    """Per entry: recompute the V2 canonical pre/post hashes and compare with
    the list expectation.  Returns (checks, prepared); booleans only."""
    checks, prepared = [], []
    for entry in item["entries"]:
        anchor, entry_ym = entry["anchor_id"], entry["entry_ym"]
        pre_months = month_set(add_months(entry_ym, -24),
                               add_months(entry_ym, -1))
        post_months = month_set(entry_ym, add_months(entry_ym, 62))
        pre_records = [r for r in records if r["month"] in pre_months]
        post_records = [r for r in records if r["month"] in post_months]
        pre_match = sha256_bytes(
            canonical_csv_bytes(item, entry, pre_records)[0]) == \
            entry["expected_pre_csv_sha256"]
        post_match = sha256_bytes(
            canonical_csv_bytes(item, entry, post_records)[0]) == \
            entry["expected_post_plaintext_csv_sha256"]
        checks.append({"anchor_id": anchor, "entry_ym": entry_ym,
                       "role": entry.get("role", ""),
                       "pre_hash_match": pre_match,
                       "post_hash_match": post_match})
        prepared.append((entry, pre_records, post_records))
    return checks, prepared


def subject_outputs(item, repo_path, out, age_recipient):
    """Verify V2 hashes, then write sealed pre+post subject files.

    All entries are verified before any subject file is written.  Only
    pass/fail booleans and ciphertext hashes leave this function: no
    recomputed/expected hash values, no post-entry counts or values."""
    started = time.time()
    try:
        records = extract_repo(repo_path)
    except subprocess.TimeoutExpired:
        raise RunFailure("timeout", "frozen extractor timed out")
    except Exception as exc:
        raise RunFailure("extract_error", f"frozen extractor: {exc}")
    extract_secs = round(time.time() - started, 2)
    checks, prepared = verify_v2_hashes(item, records)
    if not all(c["pre_hash_match"] and c["post_hash_match"] for c in checks):
        exc = RunFailure(
            "v2_hash_mismatch",
            "recomputed V2 canonical hash does not match the list "
            "expectation for at least one entry; no subject files "
            "written (pass/fail per entry in status)", retryable=False)
        exc.subject_entries = checks
        raise exc
    manifest_entries = []
    for (entry, pre_records, post_records), check in zip(prepared, checks):
        anchor = entry["anchor_id"]
        entry_out = dict(check)
        for label, recs in (("pre", pre_records), ("post", post_records)):
            folder = out / f"subjects_{label}"
            folder.mkdir(parents=True, exist_ok=True)
            encrypted = folder / f"{anchor}.csv.age"
            _age_encrypt_bytes(
                subject_csv_bytes(recs), encrypted, age_recipient,
                out / f".subject_plain_{anchor}_{label}.csv")
            entry_out[f"subjects_{label}_file"] = \
                f"subjects_{label}/{encrypted.name}"
            entry_out[f"subjects_{label}_file_sha256"] = \
                sha256_file(encrypted)
            entry_out[f"subjects_{label}_encrypted"] = True
        manifest_entries.append(entry_out)
    return manifest_entries, extract_secs


def subject_attempt_once(item, out, token, age_recipient, fetch_timeout,
                         outputs_fn=None, mode="subject_batch"):
    validate_subject_item(item)
    if not AGE_RECIPIENT_RE.match(age_recipient or ""):
        raise RunFailure("encryption_error",
                         "valid age recipient required before cloning", False)
    entries = item["entries"]
    min_entry = min(e["entry_ym"] for e in entries)
    max_entry = max(e["entry_ym"] for e in entries)
    clone = out / "_clone"
    status = {
        "repo": item["repo"], "repo_key": item["repo_key"],
        "mode": mode,
        "state_in_list": item.get("state"),
        "git_version": git_version(),
        "rename_flags": RENAME_FLAGS,
        "age_recipient_sha256": recipient_fingerprint(age_recipient),
        "extraction_hash": extraction_hash(),
        "recorded_head_sha": item["head_sha"],
        "subjects_encrypted": True,
        "plaintext_subjects_uploaded": False,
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
            status.update(current_repo=current_repo,
                          github_size_kb=meta.get("size"),
                          source_mode="github_recorded_head_sha")
            info = head_sha_clone(current_repo, item["head_sha"], clone,
                                  fetch_timeout)
        elif item.get("state") in ("gone", "local_swh"):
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
        if info["head"] != item["head_sha"]:
            raise RunFailure(
                "head_sha_unavailable",
                "fetched head != recorded head_sha; no subject files",
                retryable=False)
        status.update(fetch_secs=info["secs"], clone_bytes=info["bytes"],
                      head_sha=info["head"],
                      free_bytes_before_fetch=info["free_before"],
                      fetch_mode=("recorded_head_sha_no_tags_full_history"
                                  if status["source_mode"].startswith("github")
                                  else "swh_vault_git_bare_tar"))
        if outputs_fn is None:
            manifest_entries, extract_secs = subject_outputs(
                item, repo_path, out, age_recipient)
            status["extract_secs"] = extract_secs
        else:
            started = time.time()
            manifest_entries, extra = outputs_fn(item, repo_path, out,
                                                 age_recipient)
            status["extract_secs"] = round(time.time() - started, 2)
            status.update(extra)
        status["entries"] = manifest_entries
        status["v2_hashes_match"] = True
    except RunFailure as exc:
        if getattr(exc, "subject_entries", None):
            status["entries"] = exc.subject_entries
            status["v2_hashes_match"] = False
            exc.subject_status = status
        raise
    finally:
        if clone.exists():
            shutil.rmtree(clone, ignore_errors=True)
        tar_path = out / "_swh_vault.tar"
        if tar_path.exists():
            tar_path.unlink()
        for plain in list(out.glob(".subject_plain_*.csv")) + \
                list(out.glob(".ext_plain_*")):
            plain.unlink()
    status["clone_deleted"] = not clone.exists()
    return status


def validate_metadata_item(item):
    """Metadata list item: recorded head_sha required both sides.
    Gone items must name the recorded SWH snapshot/head revision and
    must not carry a vault-retry approval: this mode downloads only
    an already-cooked vault and never POSTs a new cook."""
    validate_item(item)
    head_sha = str(item.get("head_sha") or "")
    if not HEX40_RE.match(head_sha):
        raise RunFailure("config_error",
                         "metadata item requires recorded head_sha "
                         "(40 hex)", False)
    if item.get("state") in ("gone", "local_swh"):
        if str(item.get("swh_head_revision") or "") != head_sha:
            raise RunFailure(
                "config_error",
                "gone metadata head_sha must equal swh_head_revision",
                False)
        if item.get("swh_vault_retry_approved") is True:
            raise RunFailure(
                "config_error",
                "metadata mode does not authorise a new SWH vault "
                "cook; remove swh_vault_retry_approved", False)


def metadata_attempt_once(item, out, token, fetch_timeout):
    validate_metadata_item(item)
    entries = item["entries"]
    min_entry = min(e["entry_ym"] for e in entries)
    clone = out / "_clone"
    status = {
        "repo": item["repo"], "repo_key": item["repo_key"],
        "mode": "metadata_batch",
        "state_in_list": item.get("state"),
        "git_version": git_version(),
        "rename_flags": RENAME_FLAGS,
        "extraction_hash": extraction_hash(),
        "recorded_head_sha": item["head_sha"],
        "language_map_version": METADATA_LANGUAGE_MAP_VERSION,
        "pre_entry_only": True,
        "post_entry_values_written": False,
        "union_pre_window": [add_months(min_entry, -24),
                             add_months(max(e["entry_ym"]
                                            for e in entries), -1)],
    }
    repo_path = clone
    try:
        if item.get("state") == "live":
            _, meta = api_get(repo_api_url(item["repo"]), token)
            if meta.get("id") != item["repo_key"]:
                raise RunFailure(
                    "id_mismatch",
                    f"API id {meta.get('id')} != repo_key "
                    f"{item['repo_key']} for {item['repo']} "
                    f"(current {meta.get('full_name')})",
                    retryable=False)
            current_repo = meta.get("full_name") or item["repo"]
            status.update(current_repo=current_repo,
                          github_size_kb=meta.get("size"),
                          source_mode="github_recorded_head_sha")
            info = head_sha_clone(current_repo, item["head_sha"], clone,
                                  fetch_timeout)
        elif item.get("state") in ("gone", "local_swh"):
            status.update(
                current_repo=item["repo"], github_size_kb=None,
                source_mode="swh_vault_actions_cooked_only",
                swh_origin=item.get("swh_origin"),
                swh_snapshot=item.get("swh_snapshot"),
                swh_branch=item.get("swh_branch"),
                swh_head_revision=item.get("swh_head_revision"),
                swh_last_snapshot_date=item.get(
                    "swh_last_snapshot_date"))
            # Cooked-only is forced here, not left to workflow flags:
            # metadata mode never POSTs a new vault cook.
            info = swh_clone(item, clone, fetch_timeout,
                             require_cooked=True)
            repo_path = info.pop("repo_path")
            status.update(swh_download_bytes=info.pop("download_bytes"),
                          swh_vault_posted_at=info.pop(
                              "vault_posted_at"),
                          swh_vault_status=info.pop("vault_status"))
        else:
            raise RunFailure("config_error",
                             f"bad state {item.get('state')!r}", False)
        if info["head"] != item["head_sha"]:
            raise RunFailure(
                "head_sha_unavailable",
                "fetched head != recorded head_sha; no metadata file",
                retryable=False)
        status.update(fetch_secs=info["secs"], clone_bytes=info["bytes"],
                      head_sha=info["head"],
                      free_bytes_before_fetch=info["free_before"],
                      fetch_mode=("recorded_head_sha_no_tags_full_history"
                                  if status["source_mode"].startswith(
                                      "github")
                                  else "swh_vault_git_bare_tar"))
        started = time.time()
        metadata_entries = metadata_aggregates(repo_path, entries)
        status["metadata_secs"] = round(time.time() - started, 2)
        payload = {
            "repo": item["repo"], "repo_key": item["repo_key"],
            "state_in_list": item.get("state"),
            "recorded_head_sha": item["head_sha"],
            "head_sha": info["head"],
            "language_map_version": METADATA_LANGUAGE_MAP_VERSION,
            "rename_flags": RENAME_FLAGS,
            "pre_entry_only": True,
            "entries": metadata_entries,
        }
        metadata_path = out / "metadata.json"
        metadata_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n")
        status["metadata_file"] = "metadata.json"
        status["metadata_file_sha256"] = sha256_file(metadata_path)
        status["entries"] = metadata_entries
    finally:
        if clone.exists():
            shutil.rmtree(clone, ignore_errors=True)
        tar_path = out / "_swh_vault.tar"
        if tar_path.exists():
            tar_path.unlink()
    status["clone_deleted"] = not clone.exists()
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
    parser.add_argument("--subject-batch", action="store_true",
                        help="subject-only pass: recorded head_sha, V2 hash "
                             "check, pre+post subjects age-encrypted")
    parser.add_argument("--metadata-batch", action="store_true",
                        help="Appendix AF metadata pass: recorded head_sha, "
                             "pre-entry age/language/non-software only; "
                             "SWH cooked-vault download only, no new cook")
    parser.add_argument("--extended-batch", action="store_true",
                        help="extended fields + in-run LLM label submit "
                             "(reviews 140-150): recorded head_sha, V2 hash "
                             "check, pre+post extended rows age-encrypted")
    parser.add_argument("--frozen-bots", default="config/bots_frozen.txt")
    parser.add_argument("--frozen-bots-sha256", default="")
    parser.add_argument("--psl", default="config/public_suffix_list.dat")
    parser.add_argument("--psl-sha256", default="")
    parser.add_argument("--label-prompt", default="config/label_prompt.txt")
    parser.add_argument("--label-prompt-sha256", default="")
    parser.add_argument("--label-model", default="")
    parser.add_argument("--label", choices=["submit", "none"],
                        default="submit")
    parser.add_argument("--label-only-cids-file", default="",
                        help="JSON {repo_key: [custom_id]} for a targeted "
                             "(re)submit; each repo takes only its own ids")
    parser.add_argument("--label-only-cids-sha256", default="")
    parser.add_argument("--label-stage", choices=["none", "pre", "post", "all"],
                        default="all",
                        help="which sampled commits to submit: pre = in any "
                             "entry's pre window; post = the rest")
    args = parser.parse_args()
    if (args.label == "submit") != (args.label_stage != "none"):
        parser.error("--label-stage none goes with --label none, and only then")
    item = json.loads(args.item_json)
    if args.extended_batch and (args.subject_batch or args.metadata_batch
                                or args.local_reference
                                or args.swh_prepare_only):
        parser.error("--extended-batch cannot combine with other modes")
    if args.require_cooked_swh:
        item["_require_cooked_swh"] = True
    if args.subject_batch and args.local_reference:
        parser.error("--subject-batch has no local-reference variant; "
                     "subjects are always age-encrypted")
    if args.metadata_batch and (args.subject_batch or args.local_reference
                                or args.swh_prepare_only):
        parser.error("--metadata-batch cannot combine with "
                     "--subject-batch, --local-reference, or "
                     "--swh-prepare-only")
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
    if args.subject_batch:
        status.update(mode="subject_batch", subjects_encrypted=True,
                      plaintext_subjects_uploaded=False,
                      recorded_head_sha=item.get("head_sha"))
    ext_outputs = None
    if args.extended_batch:
        status.update(mode="extended_batch", ext_encrypted=True,
                      plaintext_text_uploaded=False,
                      recorded_head_sha=item.get("head_sha"))
        import extended
        cfg = {"label": args.label, "model": args.label_model,
               "stage": args.label_stage}
        try:
            cfg["psl"] = extended.load_psl(args.psl, args.psl_sha256)
            cfg["bot_hashes"] = extended.load_bot_hashes(
                args.frozen_bots, args.frozen_bots_sha256)
            raw = Path(args.label_prompt).read_bytes()
            if hashlib.sha256(raw).hexdigest() != args.label_prompt_sha256:
                raise ValueError("label prompt sha256 mismatch")
            cfg["prompt"], cfg["prompt_sha256"] = raw.decode(), \
                args.label_prompt_sha256
            if args.label_only_cids_file:
                if args.label != "submit":
                    raise ValueError("targeted ids need --label submit")
                cfg["only_cids"] = extended.load_only_cids(
                    args.label_only_cids_file, args.label_only_cids_sha256,
                    item.get("repo_key"))
            if args.label == "submit":
                if args.label_model != extended.EXTENDED_RUN_MODEL:
                    raise ValueError(
                        f"extended run model must be "
                        f"{extended.EXTENDED_RUN_MODEL} (LOG, review 152)")
                if not os.environ.get("ANTHROPIC_API_KEY"):
                    raise ValueError("ANTHROPIC_API_KEY secret missing")
        except (OSError, ValueError) as exc:
            parser.error(f"extended config: {exc}")
        mod = sys.modules[__name__]

        def ext_outputs(item_, repo_path, out_, recipient):
            return extended.extended_outputs(mod, item_, repo_path, out_,
                                             recipient, cfg)
    if args.metadata_batch:
        status.update(mode="metadata_batch", pre_entry_only=True,
                      post_entry_values_written=False,
                      recorded_head_sha=item.get("head_sha"),
                      language_map_version=METADATA_LANGUAGE_MAP_VERSION,
                      age_recipient_sha256=None,
                      post_encrypted=False)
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
            if args.metadata_batch:
                result = metadata_attempt_once(item, out, token,
                                               args.fetch_timeout)
            elif args.subject_batch:
                result = subject_attempt_once(item, out, token,
                                              args.age_recipient,
                                              args.fetch_timeout)
            elif args.extended_batch:
                result = subject_attempt_once(item, out, token,
                                              args.age_recipient,
                                              args.fetch_timeout,
                                              outputs_fn=ext_outputs,
                                              mode="extended_batch")
            else:
                result = attempt_once(item, out, token, args.age_recipient,
                                      args.local_reference, args.fetch_timeout)
            status.update(result)
            status.update(state="success", reason="", error="")
            last_error = None
            break
        except RunFailure as exc:
            last_error = exc
            if getattr(exc, "subject_status", None):
                status.update(exc.subject_status)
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
            for plain in list(out.glob(".subject_plain_*.csv")) + \
                    list(out.glob(".post_plain_*.csv")) + \
                    list(out.glob(".ext_plain_*")):
                plain.unlink()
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
    if args.metadata_batch:
        log_lines[1] = "post_entry_values_written_to_artifact=false"
        log_lines[2] = ("metadata: pre-entry age/language/non-software "
                        "aggregates only; no commit rows, subjects, "
                        "paths, or post-entry values written")
        for e in status.get("entries", []):
            log_lines.append(
                f"anchor={e['anchor_id']} "
                f"first_nonmerge_commit_month_preentry="
                f"{e.get('first_nonmerge_commit_month_preentry')} "
                f"age_months_at_entry={e.get('age_months_at_entry')}")
    elif args.extended_batch:
        log_lines[1] = "plaintext_text_written_to_artifact=false"
        log_lines[2] = ("sealed: pre and post extended CSVs and the label "
                        "custom map age-encrypted; temporary plaintext "
                        "deleted immediately; batch ids only in plain")
        for e in status.get("entries", []):
            log_lines.append(
                f"anchor={e['anchor_id']} "
                f"pre_hash_match={e.get('pre_hash_match')} "
                f"post_hash_match={e.get('post_hash_match')}")
    elif args.subject_batch:
        log_lines[1] = "plaintext_subjects_written_to_artifact=false"
        log_lines[2] = ("sealed: pre and post subject CSVs age-encrypted; "
                        "temporary plaintext deleted immediately after "
                        "encryption; only .age files retained; V2 hash "
                        "check recorded as pass/fail only")
        for e in status.get("entries", []):
            log_lines.append(
                f"anchor={e['anchor_id']} "
                f"pre_hash_match={e.get('pre_hash_match')} "
                f"post_hash_match={e.get('post_hash_match')} "
                f"subjects_pre_file={e.get('subjects_pre_file')} "
                f"subjects_post_file={e.get('subjects_post_file')}")
    else:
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
        **({"mode": "metadata_batch",
            "recorded_head_sha": status.get("recorded_head_sha"),
            "language_map_version": status.get("language_map_version"),
            "pre_entry_only": True,
            "post_entry_values_written": False,
            "metadata_file": status.get("metadata_file"),
            "metadata_file_sha256": status.get(
                "metadata_file_sha256"),
            "clone_deleted": status.get("clone_deleted")}
           if args.metadata_batch else {}),
        **({"mode": "subject_batch",
            "recorded_head_sha": status.get("recorded_head_sha"),
            "v2_hashes_match": status.get("v2_hashes_match"),
            "subjects_encrypted": True,
            "plaintext_subjects_uploaded": False,
            "clone_deleted": status.get("clone_deleted")}
           if args.subject_batch else {}),
        **({"mode": "extended_batch",
            "recorded_head_sha": status.get("recorded_head_sha"),
            "v2_hashes_match": status.get("v2_hashes_match"),
            "ext_encrypted": True,
            "plaintext_text_uploaded": False,
            "label_mode": status.get("label_mode"),
            "label_batches": status.get("label_batches"),
            "model": status.get("model"),
            "prompt_sha256": status.get("prompt_sha256"),
            "custom_map_file_sha256": status.get("custom_map_file_sha256"),
            "clone_deleted": status.get("clone_deleted")}
           if args.extended_batch else {}),
    }, indent=2, sort_keys=True) + "\n")
    write_checksums(out)
    print(json.dumps({k: status.get(k) for k in
                      ("repo", "repo_key", "state", "reason", "attempts",
                       "github_size_kb", "clone_bytes")}, sort_keys=True))
    return 0 if last_error is None else 1


if __name__ == "__main__":
    raise SystemExit(main())
