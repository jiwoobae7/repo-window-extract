#!/usr/bin/env python3
"""Tests for the --extended-batch pass (runner/extended.py)."""
import csv
import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "extractor"))
sys.path.insert(0, str(ROOT / "runner"))

import run_one  # noqa: E402
import extended  # noqa: E402
from filelevel_extract import extract_repo  # noqa: E402

BOTS = ["dependabot[bot]@users.noreply.github.com", "asfgit@apache.org"]
PSL_TEXT = "com\norg\nio\ngithub.io\nmx\ncom.mx\nuk\nco.uk\njp\n*.kawasaki.jp\n!city.kawasaki.jp\n"
RAW_EMAILS = ["dev@corp.example.com", "a@apache.org", "x@gmail.com",
              "dependabot[bot]@users.noreply.github.com", "z@firm.com.mx"]


def git(repo, *args, name="Dev One", email="dev@corp.example.com",
        date=None, cname=None, cemail=None):
    env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", HOME=str(repo.parent),
               GIT_AUTHOR_NAME=name, GIT_AUTHOR_EMAIL=email,
               GIT_COMMITTER_NAME=cname or name,
               GIT_COMMITTER_EMAIL=cemail or email)
    if date:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = date
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True,
                       env=env)
    assert p.returncode == 0, (args, p.stderr)
    return p.stdout.decode(errors="replace").strip()


def make_repo(tmp):
    repo = tmp / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "i18n.commitEncoding", "ISO-8859-1")

    def commit(msg, files, date, **kw):
        for f, text in files.items():
            p = repo / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
            git(repo, "add", f)
        mf = tmp / "msg"
        mf.write_bytes(msg if isinstance(msg, bytes) else msg.encode())
        git(repo, "commit", "-q", "-F", str(mf), date=date, **kw)

    big = "\n".join(f"line {i}" for i in range(40)) + "\n"
    commit("Initial import", {"src/a.py": big}, "2019-03-10T10:00:00")
    commit("Add plugin system\n\nNew API.\n\nSigned-off-by: Dev <dev@corp.example.com>\n> quoted\ngit-svn-id: https://svn/x@1",
           {"src/plugins.py": big, "docs/p.md": "x\n"}, "2019-06-02T10:00:00",
           name="Ann", email="a@apache.org", cname="Ci", cemail="z@firm.com.mx")
    commit("Bump lodash", {"package.json": "{}\n"}, "2019-11-05T10:00:00",
           name="dependabot[bot]",
           email="dependabot[bot]@users.noreply.github.com")
    commit("Caf\xe9 fix".encode("latin-1"), {"src/a.py": big + "x\n"},
           "2020-02-01T10:00:00", name="Bo", email="x@gmail.com")
    git(repo, "mv", "src/plugins.py", "src/plug.py")
    commit("Rename module", {}, "2020-08-01T10:00:00")
    (repo / "bin.dat").write_bytes(b"\x00\x01\x02")
    commit("Add binary", {}, "2020-09-01T10:00:00") if False else None
    git(repo, "add", "bin.dat")
    commit("Add binary blob", {}, "2020-09-15T10:00:00")
    # Hostile bytes (report 2026-12-31_04, defect 4): separators in the
    # message, and paths with a tab, a newline, non-ASCII and an email.
    commit(b"Sep \x1f in subject\n\nbody \x1e and \x1f here\n",
           {"odd/a\tb.txt": "t\n", "odd/n\nl.txt": "n\n",
            "odd/caf\u00e9.txt": "c\n", "odd/me@corp.example.com.txt": "e\n"},
           "2020-10-01T10:00:00")
    return repo


def item_for(repo, entries):
    records = extract_repo(repo)
    item = {"repo": "synthetic/repo", "repo_key": 42, "state": "live",
            "head_sha": git(repo, "rev-parse", "HEAD"), "entries": []}
    for e in entries:
        pre = run_one.month_set(run_one.add_months(e["entry_ym"], -24),
                                run_one.add_months(e["entry_ym"], -1))
        post = run_one.month_set(e["entry_ym"],
                                 run_one.add_months(e["entry_ym"], 62))
        ent = dict(e)
        ent["expected_pre_csv_sha256"] = run_one.sha256_bytes(
            run_one.canonical_csv_bytes(item, e, [r for r in records
                                                  if r["month"] in pre])[0])
        ent["expected_post_plaintext_csv_sha256"] = run_one.sha256_bytes(
            run_one.canonical_csv_bytes(item, e, [r for r in records
                                                  if r["month"] in post])[0])
        item["entries"].append(ent)
    return item, records


class FakeBatches:
    def __init__(self):
        self.calls = []

    def create(self, requests):
        self.calls.append(requests)

        class B:
            id = f"msgbatch_fake{len(self.calls)}"
        return B()


class FakeClient:
    def __init__(self):
        self.messages = type("M", (), {})()
        self.messages.batches = FakeBatches()


def decrypt(path, key):
    p = subprocess.run(["age", "-d", "-i", str(key), str(path)],
                       capture_output=True)
    assert p.returncode == 0, p.stderr
    return p.stdout


def main():
    tmp = Path(tempfile.mkdtemp(prefix="ext-test-"))
    key = tmp / "key.txt"
    subprocess.run(["age-keygen", "-pq", "-o", str(key)], check=True,
                   capture_output=True)
    recipient = [l.split(": ")[1] for l in key.read_text().splitlines()
                 if l.startswith("# public key:")][0]
    assert run_one.AGE_RECIPIENT_RE.match(recipient), recipient
    repo = make_repo(tmp)
    entries = [{"anchor_id": "t1", "entry_ym": "2020-01", "role": "treated"},
               {"anchor_id": "c1", "entry_ym": "2019-09",
                "role": "control_candidate"}]
    item, records = item_for(repo, entries)

    # unit: PSL, domains, names, body
    psl = extended.PSL(PSL_TEXT)
    assert psl.registrable("mail.corp.example.co.uk") == "example.co.uk"
    assert psl.registrable("firm.com.mx") == "firm.com.mx"
    assert psl.registrable("foo.github.io") == "foo.github.io"
    assert psl.registrable("a.b.kawasaki.jp") == "a.b.kawasaki.jp"
    assert psl.registrable("x.city.kawasaki.jp") == "city.kawasaki.jp"
    assert extended.domain_fields("A@Mail.Apache.ORG.", psl)[0] == "apache"
    assert extended.domain_fields("1+u@users.noreply.github.com", psl)[0] == "noreply_github"
    assert extended.domain_fields("u@github.com", psl)[0] == "org"
    assert extended.domain_fields("u@hotmail.co.uk", psl)[0] == "webmail"
    for bad in ["u@[::1]", "u@localhost", "u@(none)", "u@10.0.0.1", "nobody"]:
        assert extended.domain_fields(bad, psl)[0] == "localhost_or_invalid", bad
    assert extended.name_hash("  Jane\tDOE ") == extended.name_hash("jane doe")
    assert extended.clean_body("a\nSigned-off-by: x\n> q\ngit-svn-id: y\nb") == "a\nb"

    bots_file = tmp / "bots.txt"
    bots_file.write_text("\n".join(BOTS) + "\n")
    bsha = hashlib.sha256(bots_file.read_bytes()).hexdigest()
    try:
        extended.load_bot_hashes(bots_file, "0" * 64)
        raise AssertionError("bot sha mismatch not refused")
    except ValueError:
        pass
    prompt = "PROMPT " * 200
    cfg = {"psl": psl, "bot_hashes": extended.load_bot_hashes(bots_file, bsha),
           "prompt": prompt, "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
           "model": "claude-haiku-5-5", "label": "submit"}

    # model settings: no temperature anywhere; frozen models only
    params = extended.request_params("claude-sonnet-5-5", prompt, "x")
    assert "temperature" not in params and params["thinking"] == {"type": "between_tools"}
    assert extended.request_params("claude-haiku-5-5", prompt, "x")["thinking"] == {"type": "disabled"}
    try:
        extended.request_params("claude-opus-5-5", prompt, "x")
        raise AssertionError("unfrozen model accepted")
    except ValueError:
        pass

    # end-to-end on the synthetic repo
    out = tmp / "out"
    out.mkdir()
    client = FakeClient()
    entries_out, label_out = extended.extended_outputs(
        run_one, item, repo, out, recipient, cfg, client=client)
    assert all(e["pre_hash_match"] and e["post_hash_match"] for e in entries_out)
    v2 = {r["sha"]: r for r in records}
    seen, hostile = set(), []
    for e, ent in zip(entries_out, item["entries"]):
        for label in ("pre", "post"):
            data = decrypt(out / e[f"ext_{label}_file"], key).decode()
            rows = list(csv.DictReader(io.StringIO(data)))
            months = run_one.month_set(
                run_one.add_months(ent["entry_ym"], -24 if label == "pre" else 0),
                run_one.add_months(ent["entry_ym"], -1 if label == "pre" else 62))
            want = {s for s, r in v2.items() if r["month"] in months}
            assert {r["sha"] for r in rows} == want, (label, ent["anchor_id"])
            for r in rows:
                seen.add(r["sha"])
                for raw in RAW_EMAILS:
                    assert raw not in json.dumps(r), "raw email leaked"
                if r["subject"].startswith("Add plugin system"):
                    assert r["author_domain_class"] == "apache" and r["apache_email_flag"] == "1"
                    assert r["committer_domain_class"] == "org"
                    assert r["committer_domain_sha256"] == hashlib.sha256(b"firm.com.mx").hexdigest()
                    assert "Signed-off-by" in r["body"] and "Signed-off-by" not in r["body_clean"]
                    assert "git-svn-id" not in r["body_clean"]
                    assert "A src/plugins.py" in r["paths"] and r["paths_total"] == "2"
                if r["subject"] == "Bump lodash":
                    assert r["bot_flag"] == "1" and r["bot_regex_flag"] == "1"
                elif r["subject"].startswith("Caf"):
                    assert r["bot_flag"] == "0" and r["author_domain_class"] == "webmail"
                    assert "�" in r["subject"] or "é" in r["subject"]
                if r["subject"] == "Rename module":
                    assert json.loads(r["paths"]) == ["R src/plug.py"], r["paths"]
                if r["subject"].startswith("Sep"):
                    hostile.append(r)
                if r["subject"] == "Add binary blob":
                    assert r["n_binary"] == "1"
    assert seen == set(v2)  # every V2 commit appears in some window here
    # hostile commit: fields intact, paths decoded (not git-quoted), one
    # visible line per path, email redacted in the path too
    assert len({r["sha"] for r in hostile}) == 1 and hostile
    h = hostile[0]
    assert h["subject"] == "Sep \x1f in subject", repr(h["subject"])
    assert h["body"] == "body \x1e and \x1f here", repr(h["body"])
    hp = json.loads(h["paths"])
    assert "A odd/a\\tb.txt" in hp and "A odd/n\\nl.txt" in hp, hp
    assert "A odd/caf\u00e9.txt" in hp, hp
    assert "A odd/<email>" in hp, hp  # regex takes ".txt" as part of the domain
    assert h["paths_total"] == "4" and h["author_domain_class"] == "org"
    txt = extended.llm_input(h, "full")
    assert txt.count("\nA odd/") == 4 and "corp.example.com.txt" not in txt
    # duplicate sha refused; unknown sha refused
    hsha = h["sha"]
    for bad_list in ([hsha, hsha], ["0" * 40]):
        try:
            extended.commit_records(repo, bad_list)
            raise AssertionError(f"refusal missing for {bad_list[:1]}")
        except RuntimeError:
            pass
    # new parser == git log on this repo (names, emails, subject, body)
    meta, _ = extended.commit_records(repo)
    log = subprocess.run(["git", "-C", str(repo), "log", "--no-merges",
                          "--encoding=UTF-8", "-z",
                          "--format=%H%x00%an%x00%ae%x00%s"],
                         capture_output=True).stdout.decode("utf-8", "replace")
    parts = log.split("\0")
    for i in range(0, len(parts) - 3, 4):
        sha = parts[i].strip("\n")
        if sha == hsha:  # %s of this one contains \x1f: compared above
            continue
        assert (meta[sha]["an"], meta[sha]["ae"], meta[sha]["subject"]) == \
            (parts[i + 1], parts[i + 2], parts[i + 3]), sha
    # no plaintext left in out/
    assert not list(out.glob(".ext_plain_*"))
    for p in out.rglob("*"):
        if p.is_file() and p.suffix != ".age":
            text = p.read_bytes()
            for raw in RAW_EMAILS:
                assert raw.encode() not in text
            assert b"plugin" not in text.lower()
    # labels
    state = json.loads((out / "labels" / "batches.json").read_text())
    assert state["batch_ids"] == ["msgbatch_fake1"] and label_out["label_batches"] == 1
    cmap = json.loads(decrypt(out / "labels" / "custom_map.json.age", key))
    reqs = client.messages.batches.calls[0]
    frame = cmap.pop("_frame")
    assert frame["cap"] == extended.SAMPLE_CAP and frame["salt"] == extended.SAMPLE_SALT
    q = frame["months"]
    assert sum(v[0] + v[2] for v in q.values()) == len(seen)       # frame covers every commit
    assert all(v[1] <= v[0] for v in q.values())
    assert label_out["sample_cap"] == 100 and label_out["sample_salt"] == extended.SAMPLE_SALT
    assert len(reqs) == len(cmap) == sum(v[1] for v in q.values())  # one `full` call per sampled commit
    assert {v["call"] for v in cmap.values()} == {"full"}
    assert {v["sha"] for v in cmap.values()} <= seen
    assert label_out["label_requests"] == len(reqs)
    assert {r["custom_id"] for r in reqs} == set(cmap)
    for r in reqs:
        assert "temperature" not in r["params"]
        assert r["params"]["model"] == "claude-haiku-5-5"
        call = cmap[r["custom_id"]]["call"]
        txt = r["params"]["messages"][0]["content"]
        assert cmap[r["custom_id"]]["llm_input_sha256"] == hashlib.sha256(txt.encode()).hexdigest()
        assert call == "full" and "Files changed" in txt
        for raw in RAW_EMAILS:
            assert raw not in txt, "raw email sent to model"
    assert len({r["custom_id"] for r in reqs}) == len(reqs)
    for r in reqs:
        assert extended.CID_RE.match(r["custom_id"])
        assert r["custom_id"].split("-")[0] == cmap[r["custom_id"]]["call"]

    # targeted ids (defect 1): per-repo map, pinned sha, refusals
    mine = sorted(cmap)[:3]
    other = extended.custom_id(7, "f" * 40, "full")
    good = tmp / "only.json"
    good.write_text(json.dumps({"42": mine, "7": [other]}))
    gsha = hashlib.sha256(good.read_bytes()).hexdigest()
    assert extended.load_only_cids(good, gsha, 42) == set(mine)
    assert extended.load_only_cids(good, gsha, 7) == {other}
    for name, data, key_ in (("dup", {"42": [mine[0], mine[0]]}, 42),
                            ("cross", {"42": [mine[0]], "7": [mine[0]]}, 42),
                            ("bad", {"42": ["c1"]}, 42),
                            ("absent", {"7": [other]}, 42)):
        rk = key_
        f = tmp / f"only_{name}.json"
        f.write_text(json.dumps(data))
        try:
            extended.load_only_cids(f, hashlib.sha256(f.read_bytes()).hexdigest(), rk)
            raise AssertionError(f"only-cids {name} not refused")
        except ValueError:
            pass
    try:
        extended.load_only_cids(good, "0" * 64, 42)
        raise AssertionError("only-cids sha mismatch not refused")
    except ValueError:
        pass
    out5 = tmp / "out5"
    out5.mkdir()
    c5 = FakeClient()
    extended.extended_outputs(run_one, item, repo, out5, recipient,
                              dict(cfg, only_cids=set(mine)), client=c5)
    assert {r["custom_id"] for r in c5.messages.batches.calls[0]} == set(mine)
    out6 = tmp / "out6"
    out6.mkdir()
    try:
        extended.extended_outputs(run_one, item, repo, out6, recipient,
                                  dict(cfg, only_cids={other}), client=FakeClient())
        raise AssertionError("foreign id not refused")
    except run_one.RunFailure as exc:
        assert exc.reason == "config_error"

    # label stages: pre and post are disjoint, together equal "all", same ids
    pre_want = set()
    for ent in item["entries"]:
        months = run_one.month_set(run_one.add_months(ent["entry_ym"], -24),
                                   run_one.add_months(ent["entry_ym"], -1))
        pre_want |= {s for s, r in v2.items() if r["month"] in months}
    all_ids = {r["custom_id"] for r in reqs}
    staged = {}
    for stage in ("pre", "post"):
        o = tmp / f"out_stage_{stage}"
        o.mkdir()
        cs = FakeClient()
        _, lo = extended.extended_outputs(run_one, item, repo, o, recipient,
                                          dict(cfg, stage=stage), client=cs)
        staged[stage] = {r["custom_id"] for r in cs.messages.batches.calls[0]}
        m = json.loads(decrypt(o / "labels" / "custom_map.json.age", key))
        fr = m.pop("_frame")
        assert fr["stage"] == stage and fr["months"] == frame["months"]
        assert fr["n_sampled_all_stages"] == len(all_ids) == lo["sampled_all_stages"]
        shas = {v["sha"] for v in m.values()}
        assert (shas <= pre_want) if stage == "pre" else not (shas & pre_want)
    assert staged["pre"] and staged["post"], "synthetic repo should hit both stages"
    assert not (staged["pre"] & staged["post"]) and staged["pre"] | staged["post"] == all_ids
    (tmp / "out_bad").mkdir()
    try:
        extended.extended_outputs(run_one, item, repo, tmp / "out_bad", recipient,
                                  dict(cfg, stage="everything"), client=FakeClient())
        raise AssertionError("bad stage accepted")
    except run_one.RunFailure as exc:
        assert exc.reason == "config_error" and "stage" in str(exc)

    # validation input == main-pass input, byte for byte (defect 7)
    import validate_labels
    vlist = tmp / "vlist.jsonl"
    vshas = sorted(seen)[:3]
    vlist.write_text("".join(json.dumps({"id": f"X{i}", "repo": "o/r", "sha": s}) + "\n"
                             for i, s in enumerate(vshas))
                     + json.dumps({"id": "X9", "repo": "o/r", "sha": "e" * 40}) + "\n"
                     + json.dumps({"id": "Y1", "repo": "o/gone", "sha": vshas[0]}) + "\n")
    def fake_clone(r, dest):
        if r == "o/gone":
            raise RuntimeError("404")
        subprocess.run(["git", "clone", "-q", "--bare", str(repo), str(dest)], check=True)
    vcalls = []
    def vcreate(**params):
        vcalls.append(params)
        return SimpleNamespace(stop_reason="end_turn",
                               content=[SimpleNamespace(type="text", text='{"label":"explore","conf":0.8}')],
                               usage=SimpleNamespace(input_tokens=1, output_tokens=1,
                                                     cache_read_input_tokens=0, cache_creation_input_tokens=0))
    vclient = SimpleNamespace(messages=SimpleNamespace(create=vcreate))
    psl_file = tmp / "psl.dat"
    psl_file.write_text(PSL_TEXT)
    pf = tmp / "prompt.txt"
    pf.write_text(prompt)
    vout = tmp / "v.jsonl.age"
    summ = validate_labels.main([
        "--commits", str(vlist), "--commits-sha256", hashlib.sha256(vlist.read_bytes()).hexdigest(),
        "--prompt", str(pf), "--prompt-sha256", cfg["prompt_sha256"],
        "--psl", str(psl_file), "--psl-sha256", hashlib.sha256(psl_file.read_bytes()).hexdigest(),
        "--frozen-bots", str(bots_file), "--frozen-bots-sha256", bsha,
        "--models", "claude-haiku-5-5,claude-sonnet-5-5", "--workers", "3",
        "--age-recipient", recipient, "--out", str(vout)],
        client=vclient, clone_fn=fake_clone)
    vrows = [json.loads(l) for l in decrypt(vout, key).splitlines()]
    assert len(vrows) == 5 * 2 * 2 and len(vcalls) == 3 * 2 * 2
    st = {(r["id"], r["status"]) for r in vrows}
    assert ("X9", "commit_missing") in st and ("Y1", "clone_failed") in st
    by_sha_call = {(v["sha"], v["call"]): v["llm_input_sha256"] for v in cmap.values()}
    matched = 0
    for r in vrows:
        if r["status"] == "ok" and (vshas[int(r["id"][1:])], r["call"]) in by_sha_call:
            assert r["llm_input_sha256"] == by_sha_call[(vshas[int(r["id"][1:])], r["call"])], r
            matched += 1
    assert matched >= 3, matched   # `full` inputs byte-identical to the main pass
    assert summ["status"] == {"ok": 12, "commit_missing": 4, "clone_failed": 4}
    plain = vout.with_suffix(".summary.json").read_text()
    assert "X0" not in plain and "explore" not in plain
    assert not list(tmp.glob(".*.plain"))

    # V2 hash mismatch: refuses, writes nothing
    bad = json.loads(json.dumps(item))
    bad["entries"][0]["expected_pre_csv_sha256"] = "0" * 64
    out2 = tmp / "out2"
    out2.mkdir()
    try:
        extended.extended_outputs(run_one, bad, repo, out2, recipient, cfg,
                                  client=FakeClient())
        raise AssertionError("mismatch not refused")
    except run_one.RunFailure as exc:
        assert exc.reason == "v2_hash_mismatch"
    assert not any(out2.rglob("*"))

    # submit failure: RunFailure, ids so far kept
    class Boom(FakeClient):
        def __init__(self):
            super().__init__()

            def create(requests):
                raise RuntimeError("network")
            self.messages.batches.create = create
    out3 = tmp / "out3"
    out3.mkdir()
    try:
        extended.extended_outputs(run_one, item, repo, out3, recipient, cfg,
                                  client=Boom())
        raise AssertionError("submit error not raised")
    except run_one.RunFailure as exc:
        assert exc.reason == "label_submit_error" and not exc.retryable
    assert (out3 / "labels" / "custom_map.json.age").exists()

    # label=none: no client, no labels dir
    out4 = tmp / "out4"
    out4.mkdir()
    cfg_none = dict(cfg, label="none")
    _, lo = extended.extended_outputs(run_one, item, repo, out4, recipient,
                                      cfg_none, client=None)
    assert lo == {"label_mode": "none"} and not (out4 / "labels").exists()

    # V2 files unchanged by construction: extract_repo untouched
    fe = (ROOT / "extractor" / "filelevel_extract.py").read_bytes()
    assert hashlib.sha256(fe).hexdigest() == \
        "efbc35411322ce2019aa28480e2ae5960618a74187393239a24c3fcdfee05bfa"
    print("EXTENDED TESTS PASS")


def test_sampling():
    rows = [{"sha": f"{i:040x}", "month": "2020-0%d" % (1 + i % 6),
             "bot_flag": "1" if i % 17 == 0 else "0"} for i in range(700)]
    sel, frame = extended.sample_rows(rows, cap=100)
    sel2, frame2 = extended.sample_rows(list(reversed(rows)), cap=100)
    assert [r["sha"] for r in sel] == [r["sha"] for r in sel2] and frame == frame2  # order-free
    assert set(frame) == {"2020-0%d" % m for m in range(1, 7)}
    for qq in ("2020Q1", "2020Q2"):
        ms = [m for m in frame if extended.quarter_of(m) == qq]
        n = sum(frame[m][0] for m in ms); k = sum(frame[m][1] for m in ms)
        assert k == min(n, 100)
        assert n + sum(frame[m][2] for m in ms) == sum(1 for r in rows if extended.quarter_of(r["month"]) == qq)
    for m, (n, k, b) in frame.items():   # month counts agree with the selection
        assert k == sum(1 for r in sel if r["month"] == m) and k <= n
    assert not any(r["bot_flag"] == "1" for r in sel)
    # the chosen ones are exactly the lowest salted hashes in each quarter
    for qq in ("2020Q1", "2020Q2"):
        pool = [r for r in rows if extended.quarter_of(r["month"]) == qq and r["bot_flag"] == "0"]
        want = sorted(pool, key=lambda r: extended.sha256_text(f"{extended.SAMPLE_SALT}|{r['sha']}"))[:100]
        assert {r["sha"] for r in want} == {r["sha"] for r in sel if extended.quarter_of(r["month"]) == qq}
    small, f3 = extended.sample_rows(rows[:40], cap=100)      # under the cap: all non-bot kept
    assert len(small) == sum(1 for r in rows[:40] if r["bot_flag"] == "0")
    print("sampling ok")


if __name__ == "__main__":
    test_sampling()
    main()
