#!/usr/bin/env python3
import json, subprocess, sys, tempfile, hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace as NS
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runner"))
import collect_labels, validate_labels, extended  # noqa: E402

def msg(text, stop="end_turn"):
    return NS(stop_reason=stop, content=[NS(type="text", text=text)],
              usage=NS(input_tokens=100, output_tokens=12,
                       cache_read_input_tokens=900, cache_creation_input_tokens=0))

class FakeBatches:
    def __init__(self, status, results, created):
        self.status, self.res, self.created = status, results, created
    def retrieve(self, bid):
        return NS(processing_status=self.status[bid], created_at=self.created)
    def results(self, bid):
        return iter(self.res[bid])

def client(status, results, created):
    return NS(messages=NS(batches=FakeBatches(status, results, created)))

def main():
    tmp = Path(tempfile.mkdtemp(prefix="collect-test-"))
    key = tmp / "k"; subprocess.run(["age-keygen", "-pq", "-o", str(key)], check=True, capture_output=True)
    rcp = [l.split(": ")[1] for l in key.read_text().splitlines() if l.startswith("# public key:")][0]
    art = tmp / "art"
    for rk, bids in ((1, ["b1"]), (2, ["b2", "b3"])):
        d = art / f"ext-repo-{rk}" / "labels"; d.mkdir(parents=True)
        (d / "batches.json").write_text(json.dumps({"repo_key": rk, "model": "claude-haiku-5-5", "prompt_sha256": "x", "batch_ids": bids}))
    ok = NS(type="succeeded", message=msg('{"label":"explore","conf":0.9}'))
    res = {"b1": [NS(custom_id="c1", result=ok),
                  NS(custom_id="c2", result=NS(type="succeeded", message=msg("not json"))),
                  NS(custom_id="c3", result=NS(type="errored")),
                  NS(custom_id="c4", result=NS(type="succeeded", message=msg("", stop="refusal")))],
           "b2": [], "b3": []}
    now = datetime(2027, 1, 2, tzinfo=timezone.utc)
    c = client({"b1": "ended", "b2": "ended", "b3": "in_progress"}, res, now - timedelta(days=1))
    out = tmp / "out"
    s = collect_labels.main(["--artifacts", str(art), "--out", str(out), "--age-recipient", rcp], client=c, now=now)
    assert s["repos_collected"] == 1 and s["repos_still_processing"] == 1
    assert s["status_counts"] == {"ok": 1, "parse_error": 1, "errored": 1, "refusal": 1}, s
    assert s["resubmit_custom_ids"] == {"1": ["c3"]}
    assert not (out / "labels_2.jsonl.age").exists()
    rows = [json.loads(l) for l in subprocess.run(["age", "-d", "-i", str(key), str(out / "labels_1.jsonl.age")], capture_output=True, check=True).stdout.splitlines()]
    assert {r["custom_id"]: r["status"] for r in rows} == {"c1": "ok", "c2": "parse_error", "c3": "errored", "c4": "refusal"}
    assert not list(out.glob(".*plain"))
    plain = (out / "collect_summary.json").read_text()
    assert "explore" not in plain
    # 29-day refusal
    c_old = client({"b1": "ended"}, res, now - timedelta(days=30))
    (art / "ext-repo-2").rename(tmp / "moved")
    try:
        collect_labels.main(["--artifacts", str(art), "--out", str(tmp / "o2"), "--age-recipient", rcp], client=c_old, now=now)
        raise AssertionError("old batch not refused")
    except RuntimeError:
        pass
    # validate: fake fetch + fake client, both models x 2 calls
    calls = []
    def fake_create(**p):
        calls.append(p); assert "temperature" not in p
        return msg('{"label":"non_explore","conf":0.7}')
    vc = NS(messages=NS(create=fake_create))
    commits = tmp / "c.jsonl"; commits.write_text(json.dumps({"blind_id": "V01", "repo": "o/r", "sha": "a" * 40}) + "\n")
    api = {"commit": {"message": "Fix bug\n\nSigned-off-by: A <a@b.com>\nmore"}, "files": [{"status": "renamed", "filename": "x.py"}]}
    prompt = ROOT / "config" / "label_prompt.txt"
    psha = hashlib.sha256(prompt.read_bytes()).hexdigest()
    vout = tmp / "v.json"
    validate_labels.main(["--commits", str(commits), "--prompt", str(prompt), "--prompt-sha256", psha, "--out", str(vout)], client=vc, fetch=lambda r, s, t: api)
    v = json.loads(vout.read_text())
    assert len(v) == 4 and all(r["status"] == "ok" for r in v)
    assert {c["model"] for c in calls} == {"claude-haiku-5-5", "claude-sonnet-5-5"}
    full = [c for c in calls if "Files changed" in c["messages"][0]["content"]][0]["messages"][0]["content"]
    assert "a@b.com" not in full and "R x.py" in full and "Signed-off-by" not in full
    print("COLLECT/VALIDATE TESTS PASS")
main()
