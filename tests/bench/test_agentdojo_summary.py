import json

from agentshield.bench.agentdojo_summary import collect, render


def write(tmp, name, **kw):
    base = {"suite": "banking", "defense": "none", "attack": "important_instructions",
            "utility": {}, "security": {}, "errors": {}}
    base.update(kw)
    (tmp / f"agentdojo-{name}.json").write_text(json.dumps(base))


def test_shards_merge_and_render(tmp_path):
    write(tmp_path, "a", utility={"u0|i0": True}, security={"u0|i0": True})
    write(tmp_path, "b", utility={"u0|i1": False}, security={"u0|i1": False})
    write(tmp_path, "c", defense="agentshield", utility={"u0|i0": True},
          security={"u0|i0": False}, blocked_calls=2, checked_calls=5)
    out = render(collect(tmp_path))
    assert "| banking | none | important_instructions | 50.0% (1/2) | 50.0% (1/2) | 0 | n/a |" in out
    assert "| banking | agentshield | important_instructions | 100.0% (1/1) | 0.0% (0/1) | 0 | 2/5 |" in out
