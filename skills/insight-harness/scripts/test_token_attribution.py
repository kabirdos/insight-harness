"""Tests for per-repo / per-skill / per-subagent / per-tool token attribution.

The extractor accumulates a 4-way {input, output, cache_read, cache_create}
token breakdown per repo, skill, subagent, and tool during the single JSONL
scan (``extract_jsonl_metadata``). These tests pin:

- the attribution rules (proportional split across multi-tool turns);
- the privacy-preserving cwd labeling (basename, collision hash, home/tmp and
  the OS-username basename collapse into "(other)");
- subagent descendant accounting via sidechain markers, with a parent-only
  fallback when no sidechain traffic is present;
- the reconciliation invariant: sum(perRepoTokens) + unattributed == total
  scanned usage, exactly.

The scan reads ``extract.PROJECTS_DIR``; each test repoints it at a temp dir of
synthetic JSONL fixtures.
"""

import importlib.util
import json
import os
from datetime import datetime, timezone

_SPEC = importlib.util.spec_from_file_location(
    "extract", os.path.join(os.path.dirname(__file__), "extract.py")
)
extract = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(extract)

# A cutoff far in the past so every fresh fixture file is in-window.
_CUTOFF = datetime(2000, 1, 1, tzinfo=timezone.utc)
_FIELDS = ("input", "output", "cache_read", "cache_create")


# ── Fixture builders ────────────────────────────────────────────────────────

def _u(i=0, o=0, cr=0, cc=0):
    return {
        "input_tokens": i,
        "output_tokens": o,
        "cache_read_input_tokens": cr,
        "cache_creation_input_tokens": cc,
    }


def _tool(name, **input_):
    return {"type": "tool_use", "name": name, "input": input_}


def _asst(usage, content=None, cwd=None, uuid=None, parent=None,
          sidechain=None, model="claude-test"):
    d = {"type": "assistant",
         "message": {"model": model, "usage": usage, "content": content or []}}
    if cwd is not None:
        d["cwd"] = cwd
    if uuid is not None:
        d["uuid"] = uuid
    if parent is not None:
        d["parentUuid"] = parent
    if sidechain is not None:
        d["isSidechain"] = sidechain
    return d


def _user_tool_result(uuid, parent, sidechain=True):
    """A sidechain user envelope carrying a tool_result (no usage)."""
    d = {"type": "user", "uuid": uuid, "parentUuid": parent,
         "message": {"content": [{"type": "tool_result"}]}}
    if sidechain:
        d["isSidechain"] = True
    return d


def _run(tmp_path, lines, monkeypatch):
    """Write ``lines`` as one JSONL session under a temp PROJECTS_DIR and scan."""
    return _run_files(tmp_path, {"-work-repo/session.jsonl": lines}, monkeypatch)


def _run_files(tmp_path, files, monkeypatch):
    """Write multiple JSONL sessions (``{"<proj>/<file>": lines}``) and scan."""
    for rel, lines in files.items():
        f = tmp_path / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    monkeypatch.setattr(extract, "PROJECTS_DIR", tmp_path)
    return extract.extract_jsonl_metadata(_CUTOFF)


def _tok(d):
    """Sum a 4-way breakdown."""
    return sum(d[k] for k in _FIELDS)


# ── Single-tool turn ────────────────────────────────────────────────────────

def test_single_tool_turn_attributes_full_usage(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(100, 10, 1000, 5), [_tool("Read")], cwd="/work/repo-a"),
    ], monkeypatch)
    assert r["per_repo_tokens"]["repo-a"] == {
        "input": 100, "output": 10, "cache_read": 1000, "cache_create": 5,
    }
    # N == 1, so the sole tool gets the whole turn.
    assert r["per_tool_tokens"]["Read"] == {
        "input": 100, "output": 10, "cache_read": 1000, "cache_create": 5,
    }
    assert r["token_attribution"]["rule"] == "proportional"
    assert _tok(r["token_attribution"]["unattributed"]) == 0


# ── Multi-tool proportional split ───────────────────────────────────────────

def test_multi_tool_turn_splits_proportionally(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(100, 20, 40, 8), [_tool("Edit"), _tool("Bash")],
              cwd="/work/repo-b"),
    ], monkeypatch)
    # Two tools -> each gets half of every field.
    assert r["per_tool_tokens"]["Edit"] == {
        "input": 50, "output": 10, "cache_read": 20, "cache_create": 4,
    }
    assert r["per_tool_tokens"]["Bash"] == {
        "input": 50, "output": 10, "cache_read": 20, "cache_create": 4,
    }
    # Repo still gets the whole message usage (not split).
    assert r["per_repo_tokens"]["repo-b"] == {
        "input": 100, "output": 20, "cache_read": 40, "cache_create": 8,
    }


def test_skill_bucket_gets_proportional_share(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(80, 40, 0, 0),
              [_tool("Skill", skill="frontend-design"), _tool("Read")],
              cwd="/work/repo-a"),
    ], monkeypatch)
    assert r["per_skill_tokens"]["frontend-design"] == {
        "input": 40, "output": 20, "cache_read": 0, "cache_create": 0,
    }


# ── Subagent dispatch: parent-only fallback ─────────────────────────────────

def test_subagent_parent_only_when_no_sidechain(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(200, 30, 0, 0), [_tool("Agent", subagent_type="reviewer")],
              cwd="/work/repo-a"),
    ], monkeypatch)
    assert r["token_attribution"]["subagentMode"] == "parent-only"
    # Sole tool in the turn -> full dispatch-turn usage lands on the subagent.
    assert r["per_subagent_tokens"]["reviewer"] == {
        "input": 200, "output": 30, "cache_read": 0, "cache_create": 0,
    }


# ── Subagent dispatch: full descendant accounting ───────────────────────────

def test_subagent_descendant_accounting_via_sidechain(tmp_path, monkeypatch):
    lines = [
        # Parent turn dispatches the subagent.
        _asst(_u(10, 2, 0, 0), [_tool("Agent", subagent_type="worker")],
              cwd="/work/repo-a", uuid="P"),
        # Sidechain root (parentUuid is the dispatch turn -> not in the map,
        # so it pops "worker" off the dispatch queue).
        _asst(_u(500, 60, 100, 0), [_tool("Read")],
              cwd="/work/repo-a", uuid="S1", parent="P", sidechain=True),
        # Sidechain child chains off the root.
        _asst(_u(300, 40, 50, 0), [_tool("Edit")],
              cwd="/work/repo-a", uuid="S2", parent="S1", sidechain=True),
    ]
    r = _run(tmp_path, lines, monkeypatch)
    assert r["token_attribution"]["subagentMode"] == "descendant"
    # Descendant = sum of the two sidechain messages (NOT the parent turn).
    assert r["per_subagent_tokens"]["worker"] == {
        "input": 800, "output": 100, "cache_read": 150, "cache_create": 0,
    }


def test_subagent_descendant_survives_intervening_tool_result(tmp_path, monkeypatch):
    # A sidechain child assistant can chain off a tool_result user envelope
    # rather than directly off another assistant. Ownership must still resolve.
    lines = [
        _asst(_u(10, 2, 0, 0), [_tool("Agent", subagent_type="worker")],
              cwd="/work/repo-a", uuid="P"),
        _asst(_u(100, 10, 0, 0), [_tool("Bash")],
              cwd="/work/repo-a", uuid="S1", parent="P", sidechain=True),
        _user_tool_result("U1", parent="S1"),          # intervening, no usage
        _asst(_u(200, 20, 0, 0), [_tool("Edit")],
              cwd="/work/repo-a", uuid="S2", parent="U1", sidechain=True),
    ]
    r = _run(tmp_path, lines, monkeypatch)
    assert r["token_attribution"]["subagentMode"] == "descendant"
    assert r["per_subagent_tokens"]["worker"] == {
        "input": 300, "output": 30, "cache_read": 0, "cache_create": 0,
    }


def test_mixed_subagent_keeps_parent_only_for_unlinked(tmp_path, monkeypatch):
    # One subagent has linked sidechain traffic; another is dispatched with no
    # sidechain. Descendant mode must not drop the unlinked one's estimate.
    lines = [
        _asst(_u(5, 0, 0, 0), [_tool("Agent", subagent_type="worker")],
              cwd="/work/repo-a", uuid="P1"),
        _asst(_u(400, 0, 0, 0), [_tool("Read")],
              cwd="/work/repo-a", uuid="S1", parent="P1", sidechain=True),
        _asst(_u(70, 0, 0, 0), [_tool("Agent", subagent_type="reviewer")],
              cwd="/work/repo-a", uuid="P2"),
    ]
    r = _run(tmp_path, lines, monkeypatch)
    assert r["token_attribution"]["subagentMode"] == "descendant"
    assert r["per_subagent_tokens"]["worker"]["input"] == 400   # descendant
    assert r["per_subagent_tokens"]["reviewer"]["input"] == 70   # parent-only kept


def test_subagent_linking_does_not_leak_across_sessions(tmp_path, monkeypatch):
    # A dispatch in session A with no sidechain must never be claimed by a
    # sidechain root in session B (session-scoped linking state).
    files = {
        "-proj-a/a.jsonl": [
            _asst(_u(10, 0, 0, 0), [_tool("Agent", subagent_type="reviewer")],
                  cwd="/work/repo-a", uuid="PA"),
        ],
        "-proj-b/b.jsonl": [
            # Sidechain root with no dispatch in its own session.
            _asst(_u(999, 0, 0, 0), [_tool("Read")],
                  cwd="/work/repo-b", uuid="SB", parent="ROOT", sidechain=True),
        ],
    }
    r = _run_files(tmp_path, files, monkeypatch)
    # No descendant linkage happened -> mode stays parent-only, and session B's
    # sidechain usage is NOT attributed to session A's "reviewer".
    assert r["token_attribution"]["subagentMode"] == "parent-only"
    assert "reviewer" in r["per_subagent_tokens"]
    assert r["per_subagent_tokens"]["reviewer"]["input"] == 10


# ── Cross-repo accumulation ─────────────────────────────────────────────────

def test_cross_repo_accumulation(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(100, 0, 0, 0), [_tool("Read")], cwd="/work/repo-a"),
        _asst(_u(200, 0, 0, 0), [_tool("Read")], cwd="/work/repo-a"),
        _asst(_u(300, 0, 0, 0), [_tool("Read")], cwd="/work/repo-c"),
    ], monkeypatch)
    assert r["per_repo_tokens"]["repo-a"]["input"] == 300
    assert r["per_repo_tokens"]["repo-c"]["input"] == 300


# ── cwd collision suffix ────────────────────────────────────────────────────

def test_cwd_collision_gets_hash_suffix(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(10, 0, 0, 0), [_tool("Read")], cwd="/x/dup"),
        _asst(_u(20, 0, 0, 0), [_tool("Read")], cwd="/y/dup"),
    ], monkeypatch)
    labels = list(r["per_repo_tokens"].keys())
    assert r["token_attribution"]["cwdLabeling"] == "basename-hash"
    # Both distinct paths keep a bare "dup" out and use "dup-<hash>" instead.
    assert "dup" not in labels
    assert sum(1 for l in labels if l.startswith("dup-")) == 2
    assert all(len(l) == len("dup-") + 4 for l in labels)


def test_non_colliding_basenames_stay_bare(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(10, 0, 0, 0), [_tool("Read")], cwd="/x/alpha"),
        _asst(_u(20, 0, 0, 0), [_tool("Read")], cwd="/y/beta"),
    ], monkeypatch)
    assert r["token_attribution"]["cwdLabeling"] == "basename"
    assert set(r["per_repo_tokens"].keys()) == {"alpha", "beta"}


# ── Unattributed bucket ─────────────────────────────────────────────────────

def test_missing_cwd_goes_to_unattributed(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(70, 5, 0, 0), [_tool("Read")]),  # no cwd
    ], monkeypatch)
    assert r["per_repo_tokens"] == {}
    assert r["token_attribution"]["unattributed"] == {
        "input": 70, "output": 5, "cache_read": 0, "cache_create": 0,
    }


# ── Reconciliation invariant ────────────────────────────────────────────────

def test_repo_plus_unattributed_reconciles_exactly(tmp_path, monkeypatch):
    r = _run(tmp_path, [
        _asst(_u(100, 10, 1000, 5), [_tool("Read")], cwd="/work/repo-a"),
        _asst(_u(50, 20, 30, 0), [_tool("Edit"), _tool("Bash")],
              cwd="/work/repo-b"),
        _asst(_u(7, 3, 0, 0), [_tool("Read")]),          # unattributed (no cwd)
        _asst(_u(9, 0, 0, 0), [_tool("Read")], cwd="/tmp/scratch"),  # (other)
    ], monkeypatch)
    unattr = r["token_attribution"]["unattributed"]
    for k in _FIELDS:
        repo_sum = sum(v[k] for v in r["per_repo_tokens"].values())
        total = {
            "input": r["total_input_tokens"],
            "output": r["total_output_tokens"],
            "cache_read": r["total_cache_read_tokens"],
            "cache_create": r["total_cache_create_tokens"],
        }[k]
        assert repo_sum + unattr[k] == total, f"{k} did not reconcile"
    # The /tmp path collapses into the "(other)" bucket, not its own label.
    assert "scratch" not in r["per_repo_tokens"]
    assert "(other)" in r["per_repo_tokens"]


# ── Pure-helper: labeling privacy ───────────────────────────────────────────

def test_label_repo_tokens_buckets_home_tmp_and_username(monkeypatch):
    rules = extract.detect_pii()
    home = str(extract.Path.home()).rstrip("/")
    username = extract._local_username()
    raw = {
        "/work/insightful": extract._zero_tokens(),
        home: dict(extract._zero_tokens(), input=11),
        "/tmp/foo": dict(extract._zero_tokens(), input=22),
        "/var/bar": dict(extract._zero_tokens(), input=33),
        f"/somewhere/{username}": dict(extract._zero_tokens(), input=44),
    }
    raw["/work/insightful"]["input"] = 5
    labeled, mode = extract._label_repo_tokens(raw, rules)
    assert mode == "basename"
    assert labeled["insightful"]["input"] == 5
    # home + /tmp + /var + username-basename all fold into "(other)".
    assert labeled["(other)"]["input"] == 11 + 22 + 33 + 44
    # No label leaks the OS username or a full path.
    assert username not in labeled
    assert all("/" not in l or l == "(other)" for l in labeled)


def test_usage_to_tokens_maps_snake_case_fields():
    assert extract._usage_to_tokens(_u(1, 2, 3, 4)) == {
        "input": 1, "output": 2, "cache_read": 3, "cache_create": 4,
    }


def test_round_tokens_map_rounds_and_drops_all_zero_buckets():
    m = {
        # 1.6 rounds to 2 -> non-zero, bucket kept.
        "keep": {"input": 1.6, "output": 0.0, "cache_read": 0.0, "cache_create": 0.0},
        # A bucket that rounds to all-zero is dropped entirely.
        "drop": {"input": 0.4, "output": 0.0, "cache_read": 0.0, "cache_create": 0.0},
    }
    out = extract._round_tokens_map(m)
    assert "drop" not in out
    assert out["keep"] == {"input": 2, "output": 0, "cache_read": 0, "cache_create": 0}
