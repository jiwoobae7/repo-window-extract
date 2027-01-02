"""Extended-batch pass (reviews 140-150, LOG 2026-12-31).

Runs AFTER the frozen V2 extractor on the same recorded-head clone used by
--subject-batch.  extract_repo, ROW_FIELDS and the V2 CSV path are not
touched: this module only reads extract_repo's records (sha, month) to fix
the commit universe and the windows.

Per repo:
  1. Hardened git passes (same -c flags as extract_repo) over the
     non-merge commits reachable from HEAD: cat-file --batch for the raw
     commit objects (length-delimited, so no byte in a message can shift a
     field) and diff-tree --stdin -z for name-status -M50% and numstat
     --no-renames (NUL-separated, paths unquoted).  Duplicate shas are
     refused; every pass must return the same sha set, and that set must
     equal extract_repo's, otherwise the repo fails and nothing is written.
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


def _git(repo_path, args, env, stdin=None):
    """Bytes in, bytes out: nothing is decoded until fields are split."""
    proc = subprocess.run(
        ["git", *GIT_HARDENING, "-C", str(repo_path), *args],
        input=stdin, capture_output=True, timeout=GIT_TIMEOUT, env=env)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", "replace")[-300:]
        raise RuntimeError(f"git {args[0]} failed: {err}")
    return proc.stdout


SHA_RE = re.compile(rb"^[0-9a-f]{40}$")


def _dec(b, enc="utf-8"):
    try:
        return b.decode(enc, "replace")
    except LookupError:  # unknown encoding header
        return b.decode("utf-8", "replace")


def parse_commit_object(raw):
    """Raw commit object bytes -> (an, ae, cn, ce, subject, body).
    Length-delimited by cat-file, so no byte in a message or name can
    shift a field.  subject/body follow git's %s/%b: the first paragraph
    (leading blank lines skipped) joined by spaces, then the rest."""
    head, sep, msg = raw.partition(b"\n\n")
    if not sep:
        msg = b""
    hdr = {}
    for line in head.split(b"\n"):
        if line.startswith(b" "):  # continuation (gpgsig, mergetag)
            continue
        k, _, v = line.partition(b" ")
        hdr.setdefault(k, v)
    enc = _dec(hdr.get(b"encoding", b"utf-8")).strip() or "utf-8"

    def ident(v):
        gt = v.rfind(b">")
        lt = v.rfind(b"<", 0, gt)
        if gt < 0 or lt < 0:
            return _dec(v.strip(), enc), ""
        return _dec(v[:lt].strip(), enc), _dec(v[lt + 1:gt], enc)

    an, ae = ident(hdr.get(b"author", b""))
    cn, ce = ident(hdr.get(b"committer", b""))
    lines = _dec(msg, enc).split("\n")
    i = 0
    while i < len(lines) and not lines[i].strip():
        i += 1
    subj = []
    while i < len(lines) and lines[i].strip():
        subj.append(lines[i].rstrip())  # git %s: trailing space only
        i += 1
    while i < len(lines) and not lines[i].strip():
        i += 1
    body = "\n".join(lines[i:]).rstrip()
    return an, ae, cn, ce, " ".join(subj), body


def _cat_file(repo_path, shas, env):
    out = _git(repo_path, ["cat-file", "--batch"], env,
               stdin="".join(s + "\n" for s in shas).encode())
    objs, pos = {}, 0
    for sha in shas:
        nl = out.index(b"\n", pos)
        head = out[pos:nl].split(b" ")
        if len(head) != 3 or head[0].decode() != sha or head[1] != b"commit":
            raise RuntimeError(f"cat-file: unexpected header for {sha}")
        size = int(head[2])
        objs[sha] = out[nl + 1:nl + 1 + size]
        pos = nl + 1 + size + 1
    if pos != len(out):
        raise RuntimeError("cat-file: trailing output")
    return objs


def _diff_tree(repo_path, shas, env, mode):
    """-z token stream -> {sha: [tokens]}.  Paths arrive unquoted."""
    flags = (["--name-status", "-M50%"] if mode == "status"
             else ["--numstat", "--no-renames"])
    out = _git(repo_path, ["diff-tree", "--stdin", "-r", "-z", "--root",
                           "--always", *flags], env,
               stdin="".join(s + "\n" for s in shas).encode())
    toks = out.split(b"\0")
    if toks and toks[-1] == b"":
        toks.pop()
    res, cur, i = {}, None, 0
    while i < len(toks):
        t = toks[i]
        if mode == "status":
            if SHA_RE.match(t):  # status tokens are upper-case letters
                cur = t.decode()
                if cur in res:
                    raise RuntimeError(f"diff-tree: duplicate sha {cur}")
                res[cur] = []
                i += 1
                continue
            if cur is None:
                raise RuntimeError("diff-tree: entry before sha")
            st = t.decode()
            n = 2 if st[:1] in ("R", "C") else 1
            paths = [_dec(x) for x in toks[i + 1:i + 1 + n]]
            if len(paths) != n:
                raise RuntimeError("diff-tree: truncated entry")
            res[cur].append((st, paths[-1]))
            i += 1 + n
        else:
            if SHA_RE.match(t):
                cur = t.decode()
                if cur in res:
                    raise RuntimeError(f"diff-tree: duplicate sha {cur}")
                res[cur] = []
            else:
                if cur is None:
                    raise RuntimeError("diff-tree: entry before sha")
                p = t.split(b"\t", 2)
                if len(p) != 3:
                    raise RuntimeError("diff-tree: malformed numstat")
                res[cur].append((p[0], p[1]))
            i += 1
    return res


def commit_records(repo_path, shas=None, env=None):
    """Per-commit metadata and totals, robust to any byte in messages,
    names or paths.  shas=None: every non-merge commit reachable from HEAD
    (the set extract_repo uses).  Duplicate shas are refused, and all three
    git passes must return exactly the requested sha set."""
    if shas is None:
        shas = _git(repo_path, ["rev-list", "--no-merges", "HEAD"],
                    env).decode().split()
    shas = list(shas)
    if len(set(shas)) != len(shas):
        raise RuntimeError("duplicate sha in commit list")
    want = set(shas)
    objs = _cat_file(repo_path, shas, env)
    status = _diff_tree(repo_path, shas, env, "status")
    nums = _diff_tree(repo_path, shas, env, "numstat")
    if set(objs) != want or set(status) != want or set(nums) != want:
        raise RuntimeError("git passes returned different sha sets")
    meta, totals = {}, {}
    for sha in shas:
        an, ae, cn, ce, subj, body = parse_commit_object(objs[sha])
        meta[sha] = dict(an=an, ae=ae, cn=cn, ce=ce, subject=subj,
                         body=body, status=status[sha])
        ins = dele = nbin = 0
        for a, d in nums[sha]:
            if a == b"-" or d == b"-":
                nbin += 1
            else:
                ins += int(a)
                dele += int(d)
        totals[sha] = (ins, dele, nbin)
    return meta, totals


def show_path(path):
    """One visible line per path: control chars escaped, emails redacted."""
    esc = "".join(c if c.isprintable() else
                  c.encode("unicode_escape").decode("ascii") for c in path)
    return redact_emails(esc)


def ext_row(sha, month, m, t, psl, bot_hashes):
    paths = [f"{st[0]} {show_path(path)}" for st, path in m["status"]]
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
        "paths": json.dumps(paths[:PATHS_CAP], ensure_ascii=False), "paths_total": len(paths),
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
    paths = json.loads(row["paths"]) if row["paths"] else []
    shown = paths[:LLM_PATHS_CAP]
    more = (f"\n(+{len(paths) - len(shown)} more files)"
            if len(paths) > len(shown) else "")
    body = row["body_clean"][:LLM_BODY_CAP]
    return (f"Subject: {subj}\nMessage body:\n{body or '(none)'}\n"
            f"Files changed (status letter, path):\n"
            + ("\n".join(shown) or "(none)") + more)


CALLS = ("full", "subj")
CID_RE = re.compile(r"^(full|subj)-[0-9a-f]{40}$")
# The full and any pool run use this model only (LOG 2026-12-31, review
# 152).  Sonnet stays in MODEL_SETTINGS for the validation run only.
EXTENDED_RUN_MODEL = "claude-haiku-5-5"


def custom_id(repo_key, sha, call):
    """'<call>-<40 hex>': the call is visible to Job B (usage by model x
    call) without the sealed map; the hash hides repo and sha."""
    if call not in CALLS:
        raise ValueError(f"unknown call {call!r}")
    return f"{call}-" + sha256_text(f"{repo_key}|{sha}|{call}")[:40]


def load_only_cids(path, expected_sha256, repo_key):
    """Targeted (re)submit list: JSON {repo_key: [custom_id, ...]}, pinned
    by sha256.  Each repo takes only its own ids.  Refused: a sha mismatch,
    a malformed id, a duplicate id (within or across repos), or a repo that
    is not in the map (it should not be in the matrix)."""
    raw = open(path, "rb").read()
    got = hashlib.sha256(raw).hexdigest()
    if got != expected_sha256:
        raise ValueError(f"only-cids file sha256 {got} != {expected_sha256}")
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("only-cids file must map repo_key -> [ids]")
    seen = set()
    for key, ids in data.items():
        if not isinstance(ids, list) or not ids:
            raise ValueError(f"only-cids: empty or bad list for {key}")
        for cid in ids:
            if not isinstance(cid, str) or not CID_RE.match(cid):
                raise ValueError(f"only-cids: malformed id under {key}")
            if cid in seen:
                raise ValueError("only-cids: duplicate id")
            seen.add(cid)
    if str(repo_key) not in data:
        raise ValueError(f"only-cids: repo {repo_key} not in the map")
    return set(data[str(repo_key)])


def request_params(model, prompt, text):
    if model not in MODEL_SETTINGS:
        raise ValueError(f"model {model!r} not frozen")
    return {
        "model": model, "max_tokens": MAX_TOKENS,
        # 1-hour TTL: batch requests can start more than 5 minutes apart
        # (LOG 2027-01-02, cost cut; no change to prompt or labels).
        "system": [{"type": "text", "text": prompt,
                    "cache_control": {"type": "ephemeral", "ttl": "1h"}}],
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


# Sampling within repo x calendar quarter (LOG 2027-01-02): non-bot commits
# only; all of them when a quarter has <= SAMPLE_CAP, else the SAMPLE_CAP
# commits with the lowest sha256(SAMPLE_SALT|sha).  Deterministic and
# content-blind; the frame (counts per quarter) is kept for HT weights.
SAMPLE_CAP = 100
SAMPLE_SALT = "rwe-label-sample-v1"


def quarter_of(month):
    y, m = month.split("-")
    return f"{y}Q{(int(m) - 1) // 3 + 1}"


def sample_rows(rows, cap=SAMPLE_CAP):
    """(selected rows, frame {YYYY-MM: [n_nonbot, n_selected, n_bot]}).

    Selection is per repo x calendar quarter (one sample shared by every
    entry of the repo).  The frame is kept per calendar MONTH so that the
    weights of any month-aligned window (each entry's pre/post, rq cells,
    quarters split by an entry month) can be rebuilt: within a quarter the
    selection is a fixed-size random subset, so any month subset of it is a
    random subsample of that subset (post-stratified ratio estimator)."""
    byq, frame = {}, {}
    for r in rows:
        f = frame.setdefault(r["month"], [0, 0, 0])
        if int(r["bot_flag"]):
            f[2] += 1
            continue
        f[0] += 1
        byq.setdefault(quarter_of(r["month"]), []).append(r)
    out = []
    for q in sorted(byq):
        rs = byq[q]
        if len(rs) > cap:
            rs = sorted(rs, key=lambda r: sha256_text(
                f"{SAMPLE_SALT}|{r['sha']}"))[:cap]
        for r in rs:
            frame[r["month"]][1] += 1
        out.extend(rs)
    return sorted(out, key=lambda r: r["sha"]), dict(sorted(frame.items()))


def build_requests(repo_key, rows, model, prompt, calls=CALLS,
                   only_cids=None):
    """rows: the rows to label (the caller passes sample_rows' selection:
    non-bot, cap per repo-quarter).  Returns (requests, custom_map).
    only_cids: a targeted resubmit of ids that came back errored/expired
    (Job B); those ids must come from the sealed custom_map of the same
    repo, so they are always sampled ids.  Any other id is refused."""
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
        meta, totals = commit_records(repo_path, env=ro.GIT_ENV)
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
    manifest_entries, union, pre_shas = [], set(), set()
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
            if label == "pre":
                pre_shas.update(r["sha"] for r in recs)
        manifest_entries.append(entry_out)
    label_out = {"label_mode": cfg["label"]}
    if cfg["label"] == "submit":
        # Sample first over the whole union, then split by stage, so the
        # selection (and every custom_id) is the same whichever stage runs.
        selected, frame = sample_rows([rows[s] for s in sorted(union)],
                                      cfg.get("sample_cap", SAMPLE_CAP))
        stage = cfg.get("stage", "all")
        n_sampled = len(selected)
        if stage == "pre":
            selected = [r for r in selected if r["sha"] in pre_shas]
        elif stage == "post":
            selected = [r for r in selected if r["sha"] not in pre_shas]
        elif stage != "all":
            raise ro.RunFailure("config_error", f"bad label stage {stage!r}",
                                retryable=False)
        requests, cmap = build_requests(
            item["repo_key"], selected, cfg["model"], cfg["prompt"],
            calls=tuple(cfg.get("calls", ("full",))),
            only_cids=cfg.get("only_cids"))
        cmap["_frame"] = {"cap": cfg.get("sample_cap", SAMPLE_CAP),
                          "salt": SAMPLE_SALT, "unit": "repo x calendar quarter",
                          "stage": stage, "n_sampled_all_stages": n_sampled,
                          "months": frame}
        if cfg.get("only_cids") is not None:
            missing = len(cfg["only_cids"]) - len(requests)
            if missing:
                raise ro.RunFailure(
                    "config_error", f"{missing} targeted id(s) not in this "
                    "repo's windows", retryable=False)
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
        label_out.update(label_requests=len(requests),
                         label_stage=stage, sampled_all_stages=n_sampled,
                         sample_cap=cfg.get("sample_cap", SAMPLE_CAP),
                         sample_salt=SAMPLE_SALT,
                         union_commits=len(union),
                         nonbot_commits=sum(f[0] for f in frame.values()),
                         label_batches=len(ids),
                         custom_map_file="labels/custom_map.json.age",
                         custom_map_file_sha256=ro.sha256_file(enc),
                         model=cfg["model"],
                         prompt_sha256=cfg["prompt_sha256"])
    return manifest_entries, label_out
