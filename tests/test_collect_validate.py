#!/usr/bin/env python3
import json, subprocess, sys, tempfile, hashlib
from datetime import datetime, timezone, timedelta
from pathlib import Path
from types import SimpleNamespace as NS
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "runner"))
import collect_labels, extended  # noqa: E402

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
    def state(rk, bids, name=None):
        d = art / (name or f"batches-ext-{rk}-x"); d.mkdir(parents=True)
        (d / "batches.json").write_text(json.dumps({"repo_key": rk, "model": "claude-haiku-5-5", "prompt_sha256": "x", "batch_ids": bids}))
    state(1, ["b1"]); state(2, ["b2", "b3"])
    cid = lambda n, call="full": extended.custom_id(1, f"{n:040x}", call)
    ok = NS(type="succeeded", message=msg('{"label":"explore","conf":0.9}'))
    res = {"b1": [NS(custom_id=cid(1), result=ok),
                  NS(custom_id=cid(1), result=ok),  # repeated id: kept once
                  NS(custom_id=cid(1, "subj"), result=ok),
                  NS(custom_id=cid(2), result=NS(type="succeeded", message=msg("not json"))),
                  NS(custom_id=cid(3), result=NS(type="errored")),
                  NS(custom_id=cid(4), result=NS(type="succeeded", message=msg("", stop="refusal")))],
           "b2": [], "b3": []}
    now = datetime(2027, 1, 2, tzinfo=timezone.utc)
    c = client({"b1": "ended", "b2": "ended", "b3": "in_progress"}, res, now - timedelta(days=1))
    out = tmp / "out"
    s = collect_labels.main(["--artifacts", str(art), "--out", str(out), "--age-recipient", rcp], client=c, now=now)
    assert s["repos_collected"] == 1 and s["repos_still_processing"] == 1
    assert s["status_counts"] == {"ok": 2, "parse_error": 1, "errored": 1, "refusal": 1}, s
    assert s["duplicate_results_dropped"] == 1
    assert s["resubmit_custom_ids"] == {"1": [cid(3)]}
    u = s["usage_by_model_call"]
    assert set(u) == {"claude-haiku-5-5|full", "claude-haiku-5-5|subj"}, u
    assert u["claude-haiku-5-5|full"]["requests"] == 4 and u["claude-haiku-5-5|subj"]["requests"] == 1
    assert u["claude-haiku-5-5|subj"]["input_tokens"] == 100
    assert not (out / "labels_2.jsonl.age").exists()
    rows = [json.loads(l) for l in subprocess.run(["age", "-d", "-i", str(key), str(out / "labels_1.jsonl.age")], capture_output=True, check=True).stdout.splitlines()]
    assert len(rows) == 5 and len({r["custom_id"] for r in rows}) == 5
    assert not list(out.glob(".*plain"))
    plain = (out / "collect_summary.json").read_text()
    assert "explore" not in plain
    (art / "batches-ext-2-x" / "batches.json").unlink(); (art / "batches-ext-2-x").rmdir()
    # 29-day boundary: exactly 29 days is refused; 28d23h is not
    for age_, refused in ((timedelta(days=29), True), (timedelta(days=28, hours=23), False)):
        c_old = client({"b1": "ended"}, res, now - age_)
        try:
            collect_labels.main(["--artifacts", str(art), "--out", str(tmp / "o2"), "--age-recipient", rcp], client=c_old, now=now)
            assert not refused, "29-day batch not refused"
        except RuntimeError:
            assert refused, age_
    # duplicate batch id in one state, and two states for one repo: refused
    state(3, ["b1", "b1"])
    try:
        collect_labels.main(["--artifacts", str(art), "--out", str(tmp / "o3"), "--age-recipient", rcp], client=client({"b1": "ended"}, res, now), now=now)
        raise AssertionError("duplicate batch id not refused")
    except RuntimeError:
        pass
    (art / "batches-ext-3-x" / "batches.json").unlink(); (art / "batches-ext-3-x").rmdir()
    state(1, ["b1"], name="batches-ext-swh-1-x")
    try:
        collect_labels.main(["--artifacts", str(art), "--out", str(tmp / "o4"), "--age-recipient", rcp], client=client({"b1": "ended"}, res, now), now=now)
        raise AssertionError("two states for one repo not refused")
    except SystemExit:
        pass
    print("COLLECT TESTS PASS")
main()
