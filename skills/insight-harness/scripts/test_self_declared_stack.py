"""Tests for the self-declared "My Stack" reader (B6).

``read_self_declared_stack`` reads an OPTIONAL ``stack.json`` describing the
parts of a setup the harness cannot observe (voice/editor/terminal/mic/remote/
identity) and returns ``{"fields": {...}, "declaredAt": <iso mtime>}`` — or
None. The contract these tests pin:

- valid file → normalized, PII-scrubbed, length-capped fields + mtime;
- every failure mode (missing, malformed, oversized, non-object, non-string
  values, all-empty) returns None and NEVER raises — a broken file must not
  fail the report;
- unknown keys are ignored (with a warning);
- values are whitespace-collapsed to one line, PII-scrubbed (fail-closed), and
  capped at SELF_DECLARED_MAX_VALUE_LEN characters (scrub runs before the cap);
- the payload island carries ``selfDeclared`` (the object when present, null
  when absent) and existing island keys are untouched.
"""

import importlib.util
import json
import os
import re
from datetime import datetime, timezone

_SPEC = importlib.util.spec_from_file_location(
    "extract", os.path.join(os.path.dirname(__file__), "extract.py")
)
extract = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(extract)


# ── Helpers ──────────────────────────────────────────────────────────────────

def _write(tmp_path, content):
    """Write ``content`` (str) to a stack.json under tmp_path; return the path."""
    p = tmp_path / "stack.json"
    p.write_text(content, encoding="utf-8")
    return p


def _read(tmp_path, obj_or_text):
    """Write a dict (JSON-encoded) or raw text, then read it back."""
    text = obj_or_text if isinstance(obj_or_text, str) else json.dumps(obj_or_text)
    return extract.read_self_declared_stack(_write(tmp_path, text))


# ── Valid file ───────────────────────────────────────────────────────────────

def test_valid_file_emits_all_fields(tmp_path):
    result = _read(tmp_path, {
        "voice": "Monologue",
        "editor": "Zed",
        "terminal": "Ghostty",
        "mic": "Shure MV7",
        "remote": "Mac Mini + tmux",
        "identity": "No IDE, just plan.md and voice",
    })
    assert result["fields"] == {
        "voice": "Monologue",
        "editor": "Zed",
        "terminal": "Ghostty",
        "mic": "Shure MV7",
        "remote": "Mac Mini + tmux",
        "identity": "No IDE, just plan.md and voice",
    }
    # declaredAt is a parseable ISO8601 timestamp.
    assert isinstance(result["declaredAt"], str)
    datetime.fromisoformat(result["declaredAt"])


def test_partial_file_only_emits_present_fields(tmp_path):
    result = _read(tmp_path, {"voice": "Monologue", "identity": "voice-first"})
    assert result["fields"] == {"voice": "Monologue", "identity": "voice-first"}


def test_fields_emitted_in_canonical_order_not_file_order(tmp_path):
    # identity written first, voice second — output follows SELF_DECLARED_FIELDS.
    result = _read(tmp_path, {"identity": "a", "voice": "b"})
    assert list(result["fields"].keys()) == ["voice", "identity"]


def test_declared_at_is_file_mtime(tmp_path):
    path = _write(tmp_path, json.dumps({"voice": "Monologue"}))
    epoch = 1_700_000_000  # fixed instant so the assertion is deterministic
    os.utime(path, (epoch, epoch))
    result = extract.read_self_declared_stack(path)
    expected = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()
    assert result["declaredAt"] == expected


# ── Missing / unreadable ─────────────────────────────────────────────────────

def test_missing_file_returns_none_silently(tmp_path, capsys):
    result = extract.read_self_declared_stack(tmp_path / "does-not-exist.json")
    assert result is None
    # Absent is the common case — no warning noise.
    assert capsys.readouterr().err == ""


# ── Malformed / wrong-type JSON ──────────────────────────────────────────────

def test_malformed_json_returns_none(tmp_path, capsys):
    result = _read(tmp_path, "{ not valid json")
    assert result is None
    assert "malformed JSON" in capsys.readouterr().err


def test_non_object_json_list_returns_none(tmp_path, capsys):
    result = _read(tmp_path, "[1, 2, 3]")
    assert result is None
    assert "expected a JSON object" in capsys.readouterr().err


def test_non_object_json_string_returns_none(tmp_path):
    assert _read(tmp_path, '"just a string"') is None


def test_non_utf8_bytes_returns_none(tmp_path, capsys):
    p = tmp_path / "stack.json"
    p.write_bytes(b'{"voice": "\xff\xfe"}')  # invalid UTF-8 payload
    assert extract.read_self_declared_stack(p) is None
    assert "UTF-8" in capsys.readouterr().err


# ── Size guard ───────────────────────────────────────────────────────────────

def test_oversized_file_returns_none_without_parsing(tmp_path, capsys):
    # Valid JSON, but larger than the 16KB cap — must be refused before parse.
    big = json.dumps({"identity": "a" * (extract.SELF_DECLARED_MAX_FILE_BYTES + 100)})
    assert len(big) > extract.SELF_DECLARED_MAX_FILE_BYTES
    result = _read(tmp_path, big)
    assert result is None
    assert "exceeds" in capsys.readouterr().err


# ── Unknown keys ─────────────────────────────────────────────────────────────

def test_unknown_keys_ignored_with_warning(tmp_path, capsys):
    result = _read(tmp_path, {"voice": "Monologue", "bogus": "x", "gpu": "y"})
    assert result["fields"] == {"voice": "Monologue"}
    err = capsys.readouterr().err
    assert "unknown keys" in err
    assert "bogus" in err and "gpu" in err


# ── Non-string values ────────────────────────────────────────────────────────

def test_non_string_values_ignored_with_warning(tmp_path, capsys):
    result = _read(tmp_path, {"voice": 123, "editor": "Zed", "mic": ["a"]})
    assert result["fields"] == {"editor": "Zed"}
    err = capsys.readouterr().err
    assert "non-string value for 'voice'" in err
    assert "non-string value for 'mic'" in err


# ── Empty / whitespace-only ──────────────────────────────────────────────────

def test_all_empty_values_returns_none(tmp_path):
    assert _read(tmp_path, {"voice": "   ", "editor": "\n\t "}) is None


def test_empty_object_returns_none(tmp_path):
    assert _read(tmp_path, {}) is None


def test_whitespace_collapsed_to_one_line(tmp_path):
    result = _read(tmp_path, {"identity": "line1\n\n  line2\t tab"})
    assert result["fields"]["identity"] == "line1 line2 tab"


# ── Length capping ───────────────────────────────────────────────────────────

def test_long_value_truncated_with_ellipsis(tmp_path):
    result = _read(tmp_path, {"identity": "a" * 200})
    value = result["fields"]["identity"]
    assert len(value) == extract.SELF_DECLARED_MAX_VALUE_LEN
    assert value.endswith("…")


def test_value_at_cap_is_untouched(tmp_path):
    exact = "a" * extract.SELF_DECLARED_MAX_VALUE_LEN
    result = _read(tmp_path, {"identity": exact})
    assert result["fields"]["identity"] == exact


# ── PII scrub ────────────────────────────────────────────────────────────────

def test_github_owner_scrubbed_from_value(tmp_path):
    # Owner-aware scrub redacts github.com/<owner>/ even when <owner> is not the
    # local OS username — deterministic, environment-independent.
    result = _read(tmp_path, {"remote": "syncs from github.com/acme-corp/infra"})
    value = result["fields"]["remote"]
    assert "acme-corp" not in value
    assert "<your-username>" in value


def test_scrub_runs_before_cap(tmp_path):
    # A value at exactly the cap whose scrub replacement is LONGER than the text
    # it replaces must still emit within the cap (scrub, then truncate).
    raw = "github.com/x/" + "a" * (extract.SELF_DECLARED_MAX_VALUE_LEN - len("github.com/x/"))
    assert len(raw) == extract.SELF_DECLARED_MAX_VALUE_LEN
    result = _read(tmp_path, {"remote": raw})
    value = result["fields"]["remote"]
    assert len(value) <= extract.SELF_DECLARED_MAX_VALUE_LEN
    assert "github.com/x/" not in value  # bare owner did not survive
    assert value.endswith("…")           # scrub grew it past the cap, so it truncated


# ── Payload island emission ──────────────────────────────────────────────────

def _minimal_data(self_declared=None):
    """Smallest data dict generate_html accepts (mirrors test_work_surfaces)."""
    return {
        "session_meta_summary": {},
        "jsonl_metadata": {},
        "settings": {},
        "skill_inventory": [],
        "installed_plugins": [],
        "permissions_profile": {},
        "harness_files": {},
        "custom_agents": [],
        "self_declared": self_declared,
    }


_ISLAND_RE = re.compile(
    r'<script type="application/json" id="harness-data">(.*?)</script>', re.DOTALL
)


def _island(html):
    """Parse the embedded harness-data JSON island out of the generated HTML."""
    m = _ISLAND_RE.search(html)
    assert m, "harness-data island not found in HTML"
    payload = m.group(1).replace(r"<\/script>", "</script>")
    return json.loads(payload)


def test_island_carries_self_declared_when_present():
    declared = {
        "fields": {"voice": "Monologue", "editor": "Zed"},
        "declaredAt": "2026-06-04T12:00:00+00:00",
    }
    html = extract.generate_html(_minimal_data(self_declared=declared))
    island = _island(html)
    assert island["selfDeclared"] == declared


def test_island_self_declared_is_null_when_absent():
    html = extract.generate_html(_minimal_data(self_declared=None))
    island = _island(html)
    assert island["selfDeclared"] is None


def test_island_absence_does_not_disturb_other_keys():
    # selfDeclared is purely additive — the pre-existing keys still emit.
    html = extract.generate_html(_minimal_data(self_declared=None))
    island = _island(html)
    for key in ("stats", "workSurfaces", "toolUsage", "skillInventory"):
        assert key in island
