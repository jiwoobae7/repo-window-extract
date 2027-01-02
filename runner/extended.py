"""Extended-batch pass (reviews 140-150, LOG 2026-12-31).

Runs AFTER the frozen V2 extractor on the same recorded-head clone used by
--subject-batch.  extract_repo, ROW_FIELDS and the V2 CSV path are not
touched: this module only reads extract_repo's records (sha, month) to fix
the commit universe and the windows.

Per repo:
  1. Two hardened git log passes over HEAD (same flags as extract_repo):
     (a) %H %an %ae %cn %ce %s %b + --name-status -M50%
     (b) %H + --numstat --no-renames
     Their sha sets must equal each other AND extract_repo's sha set,
     otherwise the repo fails and nothing is written.
  2. Derived fields per commit: name hashes, email-domain class + hashed
     registrable domain (pinned PSL), apache flags, capped body + cleaned
     body, capped paths with status letters, ins/del/binary totals, exact
     frozen-BOTS flag (analysis rule) + separate regex flag.  Raw emails,
     names and domains are never written.
  3. Per entry, rows in the runner's own windows (entry-24..entry-1 and
     entry..entry+62, by the V2 record's author-date month) are written as
     ext_pre/<anchor>.csv.age and ext_post/<anchor>.csv.age.  BOTH are
     age-encrypted, as in the subject pass; nothing is decrypted on Actions.
  4. Labelling: one request per (repo_key, sha, call) over the union of
     entry windows, call in {full, subj}.  Requests go to the Message
     Batches API from inside this job.  Written: labels/batches.json (batch
     ids only, plain) and labels/custom_map.json.age (custom_id -> sha, call;
     sealed).  Collection happens later in a separate job (collect_labels.py)
     that never clones a repo and never decrypts anything.
"""

import csv
import hashlib
import io
import json
import re
import subprocess
import unicodedata

EXT_FIELDS = [
    "sha", "month", "author_name_sha256", "committer_name_sha256",
    "author_domain_class", "author_domain_sha256", "apache_email_flag",
    "committer_domain_class", "committer_domain_sha256",
    "committer_apache_flag", "subject", "body", "body_truncated",
    "body_clean", "paths", "paths_total", "paths_truncated", "ins_total",
    "del_total", "n_binary", "bot_flag", "bot_regex_flag",
]
SUBJECT_CAP = 300
BODY_CAP = 4000
PATHS_CAP = 500
# Caps for what is SENT to the model (stored caps above are larger).
LLM_BODY_CAP = 1500
LLM_PATHS_CAP = 50
GIT_TIMEOUT = 1800
# Same -c hardening as filelevel_extract.extract_repo.
GIT_HARDENING = ["-c", "diff.renameLimit=1000", "-c", "core.fsmonitor=",
                 "-c", "core.pager=cat", "-c", "diff.external=",
                 "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0"]
RS, FS = "\x1e", "\x1f"
FMT_A = f"{RS}%H{FS}%an{FS}%ae{FS}%cn{FS}%ce{FS}%s{FS}%b{FS}"
FMT_B = f"{RS}%H{FS}"
WEBMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "msn.com", "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com",
    "aol.com", "protonmail.com", "proton.me", "gmx.com", "gmx.de", "gmx.net",
    "web.de", "mail.ru", "yandex.com", "yandex.ru", "qq.com", "163.com",
    "126.com", "foxmail.com", "sina.com", "naver.com", "hanmail.net",
}
WEBMAIL_PREFIX = ("hotmail.", "yahoo.", "live.", "outlook.", "gmx.",
                  "yandex.")
BOT_REGEX = re.compile(r"(\[bot\]|dependabot|renovate|github-actions|"
                       r"(^|[^a-z])bot([^a-z]|$))", re.I)
TRAILER = re.compile(r"^(signed-off-by|co-authored-by|reviewed-by|acked-by|"
                     r"tested-by|reported-by|change-id|cc):", re.I)
STATUS_LINE = re.compile(r"^[ACDMRTUXB]\d*\t")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def redact_emails(text):
    """Bodies carry emails (trailers, quotes); none are stored or sent."""
    return EMAIL_RE.sub("<email>", text or "")


def sha256_text(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def name_hash(name):
    n = " ".join(unicodedata.normalize("NFKC", name or "").casefold().split())
    return sha256_text(n) if n else ""


class PSL:
    """Public Suffix List with exact, wildcard and exception rules."""

    def __init__(self, text):
        self.exact, self.wild, self.exc = set(), set(), set()
        for line in text.splitlines():
            line = line.strip().lower()
            if not line or line.startswith("//"):
                continue
            line = line.split()[0]
            if line.startswith("!"):
                self.exc.add(line[1:])
            elif line.startswith("*."):
                self.wild.add(line[2:])
            else:
                self.exact.add(line)

    def public_suffix(self, host):
        labels = host.split(".")
        for i in range(len(labels)):
            if ".".join(labels[i:]) in self.exc:
                return ".".join(labels[i + 1:])
        for i in range(len(labels)):  # longest match first
            cand = ".".join(labels[i:])
            if cand in self.exact:
                return cand
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wild:
                return cand
        return labels[-1]

    def registrable(self, host):
        ps = self.public_suffix(host)
        labels, n = host.split("."), len(ps.split("."))
        return host if len(labels) <= n else ".".join(labels[-(n + 1):])


def domain_fields(email, psl):
    """(class, org_domain_sha256, apache_flag).  Raw domain never returned."""
    e = (email or "").strip().lower()
    host = e.rsplit("@", 1)[1].strip().rstrip(".") if "@" in e else ""
    if (not host or "." not in host or host in ("localhost", "(none)")
            or host.startswith("[") or ":" in host
            or re.fullmatch(r"[0-9.]+", host)):
        return "localhost_or_invalid", "", 0
    if host == "apache.org" or host.endswith(".apache.org"):
        return "apache", "", 1
    if host == "noreply.github.com" or host.endswith(".noreply.github.com"):
        return "noreply_github", "", 0
    reg = psl.registrable(host)
    if reg in WEBMAIL or host in WEBMAIL or host.startswith(WEBMAIL_PREFIX):
        return "webmail", "", 0
    return "org", sha256_text(reg), 0


def clean_body(body):
    out = []
    for line in (body or "").splitlines():
        s = line.strip()
        if TRAILER.match(s) or s.startswith(">") or \
                s.lower().startswith("git-svn-id:"):
            continue
        out.append(line)
    return "\n".join(out).strip()


def load_bot_hashes(path, expected_sha256):
    raw = open(path, "rb").read()
    got = hashlib.sha256(raw).hexdigest()
    if got != expected_sha256:
        raise ValueError(f"frozen BOTS file sha256 {got} != {expected_sha256}")
    return {sha256_text(l.strip().lower()) for l in raw.decode().splitlines()
            if l.strip() and not l.startswith("#")}


def load_psl(path, expected_sha256):
    raw = open(path, "rb").read()
    got = hashlib.sha256(raw).hexdigest()
    if got != expected_sha256:
        raise ValueError(f"PSL sha256 {got} != {expected_sha256}")
    return PSL(raw.decode("utf-8"))


def _git(repo_path, args, env):
    proc = subprocess.run(
        ["git", *GIT_HARDENING, "-C", str(repo_path), *args],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        timeout=GIT_TIMEOUT, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {proc.stderr[-300:]}")
    return proc.stdout


def git_passes(repo_path, env=None):
    """Two git log passes over HEAD (non-merge commits, as extract_repo)."""
    a = _git(repo_path, ["log", "--no-merges", "--encoding=UTF-8",
                         f"--format={FMT_A}", "--name-status", "-M50%"], env)
    b = _git(repo_path, ["log", "--no-merges", f"--format={FMT_B}",
                         "--numstat", "--no-renames"], env)
    meta = {}
    for rec in a.split(RS)[1:]:
        parts = rec.split(FS, 7)
        if len(parts) != 8:
            raise RuntimeError("pass A: malformed record")
        sha, an, ae, cn, ce, subj, body, tail = parts
        status = [l for l in tail.splitlines() if STATUS_LINE.match(l)]
        if sha in meta:
            continue
        meta[sha] = dict(an=an, ae=ae, cn=cn, ce=ce, subject=subj,
                         body=body.strip("\n"), status=status)
    totals = {}
    for rec in b.split(RS)[1:]:
        sha, _, tail = rec.partition(FS)
        ins = dele = nbin = 0
        for line in tail.splitlines():
            p = line.split("\t")
            if len(p) < 3:
                continue
            if p[0] == "-" or p[1] == "-":
                nbin += 1
            else:
                ins += int(p[0])
                dele += int(p[1])
        totals.setdefault(sha, (ins, dele, nbin))
    if set(meta) != set(totals):
        raise RuntimeError("pass A / pass B sha sets differ")
    return meta, totals


def ext_row(sha, month, m, t, psl, bot_hashes):
    paths = []
    for line in m["status"]:
        p = line.split("\t")
        paths.append(f"{p[0][0]} {p[-1]}")
    ac, ah, af = domain_fields(m["ae"], psl)
    cc, ch, cf = domain_fields(m["ce"], psl)
    email = (m["ae"] or "").strip().lower()
    body = redact_emails(m["body"])
    return {
        "sha": sha, "month": month,
        "author_name_sha256": name_hash(m["an"]),
        "committer_name_sha256": name_hash(m["cn"]),
        "author_domain_class": ac, "author_domain_sha256": ah,
        "apache_email_flag": af,
        "committer_domain_class": cc, "committer_domain_sha256": ch,
        "committer_apache_flag": cf,
        "subject": redact_emails(m["subject"])[:SUBJECT_CAP],
        "body": body[:BODY_CAP], "body_truncated": int(len(body) > BODY_CAP),
        "body_clean": clean_body(body[:BODY_CAP]),
        "paths": "\n".join(paths[:PATHS_CAP]), "paths_total": len(paths),
        "paths_truncated": int(len(paths) > PATHS_CAP),
        "ins_total": t[0], "del_total": t[1], "n_binary": t[2],
        "bot_flag": int(bool(email) and sha256_text(email) in bot_hashes),
        "bot_regex_flag": int(bool(BOT_REGEX.search(f"{m['an']} {email}"))),
    }


def ext_csv_bytes(rows):
    buf = io.StringIO(newline="")
    w = csv.DictWriter(buf, fieldnames=EXT_FIELDS, lineterminator="\n")
    w.writeheader()
    w.writerows(sorted(rows, key=lambda r: (r["month"], r["sha"])))
    return buf.getvalue().encode("utf-8")


# ---------------- labelling ----------------

LABEL_SCHEMA = {
    "type": "object",
    "properties": {
        "label": {"type": "string", "enum": ["explore", "non_explore"]},
        "conf": {"type": "number"},
    },
    "required": ["label", "conf"],
    "additionalProperties": False,
}
# Frozen request settings per model (LOG 2026-12-31).  No temperature:
# non-default sampling parameters are rejected by these models.
MODEL_SETTINGS = {
    "claude-haiku-5-5": {"thinking": {"type": "disabled"}},
    "claude-sonnet-5-5": {"thinking": {"type": "between_tools"}},
}
MAX_TOKENS = 256
BATCH_MAX_REQUESTS = 50_000
BATCH_MAX_BYTES = 200 * 1024 * 1024


def llm_input(row, call):
    subj = row["subject"]
    if call == "subj":
        return f"Subject: {subj}"
    paths = row["paths"].split("\n") if row["paths"] else []
    shown = paths[:LLM_PATHS_CAP]
    more = (f"\n(+{len(paths) - len(shown)} more files)"
            if len(paths) > len(shown) else "")
    body = row["body_clean"][:LLM_BODY_CAP]
    return (f"Subject: {subj}\nMessage body:\n{body or '(none)'}\n"
            f"Files changed (status letter, path):\n"
            + ("\n".join(shown) or "(none)") + more)


def custom_id(repo_key, sha, call):
    return sha256_text(f"{repo_key}|{sha}|{call}")[:32]


def request_params(model, prompt, text):
    if model not in MODEL_SETTINGS:
        raise ValueError(f"model {model!r} not frozen")
    return {
        "model": model, "max_tokens": MAX_TOKENS,
        "system": [{"type": "text", "text": prompt,
                    "cache_control": {"type": "ephemeral"}}],
        "messages": [{"role": "user", "content": text}],
        "output_config": {"effort": "low",
                          "format": {"type": "json_schema",
                                     "schema": LABEL_SCHEMA}},
        **MODEL_SETTINGS[model],
    }


def split_requests(requests):
    chunk, size = [], 0
    for r in requests:
        n = len(json.dumps(r).encode())
        if chunk and (len(chunk) >= BATCH_MAX_REQUESTS
                      or size + n > BATCH_MAX_BYTES):
            yield chunk
            chunk, size = [], 0
        chunk.append(r)
        size += n
    if chunk:
        yield chunk


def build_requests(repo_key, rows, model, prompt, calls=("full", "subj"),
                   only_cids=None):
    """rows: unique ext rows for the union window.  Returns (requests,
    custom_map).  Every row is labelled, bots included.  only_cids: a
    targeted resubmit of ids that came back errored/expired (Job B)."""
    requests, cmap = [], {}
    for row in rows:
        for call in calls:
            text = llm_input(row, call)
            cid = custom_id(repo_key, row["sha"], call)
            if only_cids is not None and cid not in only_cids:
                continue
            cmap[cid] = {"sha": row["sha"], "call": call,
                         "llm_input_sha256": sha256_text(text)}
            requests.append({"custom_id": cid,
                             "params": request_params(model, prompt, text)})
    return requests, cmap


def submit_batches(client, requests):
    """Create batches; return their ids in order.  Called once per repo job;
    a failed job is re-dispatched as a whole, never resubmitted here."""
    ids = []
    for chunk in split_requests(requests):
        batch = client.messages.batches.create(requests=chunk)
        ids.append(batch.id)
    return ids


def extended_outputs(ro, item, repo_path, out, age_recipient, cfg,
                     client=None):
    """ro = the run_one module (for RunFailure, windows, sealing).
    cfg: dict(psl, bot_hashes, prompt, prompt_sha256, model, label)."""
    try:
        records = ro.extract_repo(repo_path)
    except subprocess.TimeoutExpired:
        raise ro.RunFailure("timeout", "frozen extractor timed out")
    except Exception as exc:
        raise ro.RunFailure("extract_error", f"frozen extractor: {exc}")
    checks, prepared = ro.verify_v2_hashes(item, records)
    if not all(c["pre_hash_match"] and c["post_hash_match"] for c in checks):
        exc = ro.RunFailure(
            "v2_hash_mismatch",
            "recomputed V2 canonical hash does not match the list; no "
            "extended files written", retryable=False)
        exc.subject_entries = checks
        raise exc
    try:
        meta, totals = git_passes(repo_path, env=ro.GIT_ENV)
    except subprocess.TimeoutExpired:
        raise ro.RunFailure("timeout", "extended git pass timed out")
    except Exception as exc:
        raise ro.RunFailure("extract_error", f"extended git pass: {exc}")
    v2_shas = {r["sha"] for r in records}
    if set(meta) != v2_shas:
        raise ro.RunFailure(
            "ext_sha_mismatch",
            f"extended sha set != V2 sha set (ext_only="
            f"{len(set(meta) - v2_shas)}, v2_only={len(v2_shas - set(meta))})",
            retryable=False)
    month = {r["sha"]: r["month"] for r in records}
    rows = {s: ext_row(s, month[s], meta[s], totals[s], cfg["psl"],
                       cfg["bot_hashes"]) for s in v2_shas}
    manifest_entries, union = [], set()
    for (entry, pre_records, post_records), check in zip(prepared, checks):
        anchor = entry["anchor_id"]
        entry_out = dict(check)
        for label, recs in (("pre", pre_records), ("post", post_records)):
            folder = out / f"ext_{label}"
            folder.mkdir(parents=True, exist_ok=True)
            enc = folder / f"{anchor}.csv.age"
            ro._age_encrypt_bytes(
                ext_csv_bytes([rows[r["sha"]] for r in recs]), enc,
                age_recipient, out / f".ext_plain_{anchor}_{label}.csv")
            entry_out[f"ext_{label}_file"] = f"ext_{label}/{enc.name}"
            entry_out[f"ext_{label}_file_sha256"] = ro.sha256_file(enc)
            union.update(r["sha"] for r in recs)
        manifest_entries.append(entry_out)
    label_out = {"label_mode": cfg["label"]}
    if cfg["label"] == "submit":
        requests, cmap = build_requests(
            item["repo_key"], [rows[s] for s in sorted(union)],
            cfg["model"], cfg["prompt"], only_cids=cfg.get("only_cids"))
        if cfg.get("only_cids") is not None and \
                len(requests) != len(cfg["only_cids"]):
            raise ro.RunFailure("config_error", "resubmit ids not all found",
                                retryable=False)
        if client is None:
            import anthropic  # pinned in the workflow
            client = anthropic.Anthropic()  # ANTHROPIC_API_KEY secret
        (out / "labels").mkdir(parents=True, exist_ok=True)
        # Seal the map BEFORE submitting, so a crash after submit still
        # leaves a usable map; batch ids are written as each batch is made.
        enc = out / "labels" / "custom_map.json.age"
        ro._age_encrypt_bytes(
            json.dumps(cmap, sort_keys=True).encode(), enc, age_recipient,
            out / ".ext_plain_custom_map.json")
        ids = []
        state = out / "labels" / "batches.json"
        try:
            for chunk in split_requests(requests):
                ids.append(client.messages.batches.create(requests=chunk).id)
                state.write_text(json.dumps({
                    "repo_key": item["repo_key"], "model": cfg["model"],
                    "prompt_sha256": cfg["prompt_sha256"],
                    "batch_ids": ids}, indent=2) + "\n")
        except Exception as exc:
            name = type(exc).__name__
            raise ro.RunFailure(
                "label_submit_error",
                f"{name} after {len(ids)} batch(es); ids kept in "
                "labels/batches.json", retryable=False)
        label_out.update(label_batches=len(ids),
                         custom_map_file="labels/custom_map.json.age",
                         custom_map_file_sha256=ro.sha256_file(enc),
                         model=cfg["model"],
                         prompt_sha256=cfg["prompt_sha256"])
    return manifest_entries, label_out
