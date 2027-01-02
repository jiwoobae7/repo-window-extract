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
    seen = set()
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
                    assert r["paths"].startswith("R src/plug.py"), r["paths"]
                if r["subject"] == "Add binary blob":
                    assert r["n_binary"] == "1"
    assert seen == set(v2)  # every V2 commit appears in some window here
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
    assert len(reqs) == 2 * len(seen) == len(cmap)
    assert {v["sha"] for v in cmap.values()} == seen
    assert {r["custom_id"] for r in reqs} == set(cmap)
    for r in reqs:
        assert "temperature" not in r["params"]
        assert r["params"]["model"] == "claude-haiku-5-5"
        call = cmap[r["custom_id"]]["call"]
        txt = r["params"]["messages"][0]["content"]
        assert cmap[r["custom_id"]]["llm_input_sha256"] == hashlib.sha256(txt.encode()).hexdigest()
        assert (call == "subj") == ("Files changed" not in txt)
        for raw in RAW_EMAILS:
            assert raw not in txt, "raw email sent to model"
    assert len({r["custom_id"] for r in reqs}) == len(reqs)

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


if __name__ == "__main__":
    main()
