"""F11 benchmark harness: corpus determinism and guard (T1), scorer (T2), committed comparison
(T3) and the `make bench` gate (T4)."""

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from synthetic_guard import find_real_values, is_synthetic

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "bench"))

import corpus  # noqa: E402
import gate  # noqa: E402
import score  # noqa: E402

COMMITTED = ROOT / "bench" / "results" / "latest.json"


def committed() -> dict[str, Any]:
    data: dict[str, Any] = json.loads(COMMITTED.read_text())
    return data


# T1 ---------------------------------------------------------------------------------------------
def test_same_seed_gives_the_same_bytes_across_processes(tmp_path: Path) -> None:
    outs = []
    for name in ("a", "b"):
        out = tmp_path / f"{name}.jsonl"
        cmd = [sys.executable, str(ROOT / "bench/corpus.py"), "--seed", "7", "--docs", "500"]
        subprocess.run([*cmd, "--out", str(out)], check=True, capture_output=True)
        outs.append(out.read_bytes())
    assert outs[0] == outs[1] == corpus.generate(7, 500)
    assert corpus.generate(8, 500) != outs[0]


def test_every_gold_value_is_synthetic_and_the_guard_finds_nothing(tmp_path: Path) -> None:
    data = corpus.generate(3, 3000)
    kinds, entities = set(), set()
    for line in data.decode("utf-8").splitlines():
        doc = json.loads(line)
        kinds.add(doc["kind"])
        for entity, start, end in doc["spans"]:
            entities.add(entity)
            assert is_synthetic(entity, doc["text"][start:end]), (entity, doc["text"][start:end])
    assert kinds == {"log", "chat", "csv", "code"}
    assert entities == set(score.ENTITIES)
    path = tmp_path / "corpus.jsonl"
    path.write_bytes(data)
    assert find_real_values([path]) == []


def test_reserved_ranges_are_flagged() -> None:
    for line in corpus.generate(5, 2000).decode("utf-8").splitlines():
        doc = json.loads(line)
        flagged = set(doc.get("reserved", []))
        for i, (entity, start, end) in enumerate(doc["spans"]):
            value = doc["text"][start:end]
            assert (i in flagged) == corpus.reserved_range(entity, value), value


# T2 ---------------------------------------------------------------------------------------------
def test_scorer_strict_overlap_wrong_entity_and_unsupported() -> None:
    gold = [[("EMAIL_ADDRESS", 5, 20), ("PHONE_NUMBER", 30, 42), ("API_KEY", 50, 70)]]
    pred = [[("EMAIL_ADDRESS", 0, 20), ("US_SSN", 30, 42), ("IP_ADDRESS", 80, 90)]]
    s = score.score(gold, pred, ["EMAIL_ADDRESS", "PHONE_NUMBER", "US_SSN", "IP_ADDRESS"])
    email = s["EMAIL_ADDRESS"]
    assert email["strict"] is not None and email["overlap"] is not None
    assert email["strict"]["precision"] == 0.0 and email["strict"]["recall"] == 0.0
    assert email["overlap"]["f1"] == 1.0  # same entity, overlapping span
    phone = s["PHONE_NUMBER"]["overlap"]
    assert phone is not None and phone["recall"] == 0.0  # right span, wrong entity
    ssn = s["US_SSN"]["overlap"]
    assert ssn is not None and ssn["precision"] == 0.0
    assert s["API_KEY"] == {"strict": None, "overlap": None}  # tool lacks it: n/a, not zero


def test_scorer_matches_one_to_one() -> None:
    gold = [[("EMAIL_ADDRESS", 0, 10), ("EMAIL_ADDRESS", 12, 20)]]
    dup = score.score(
        gold, [[("EMAIL_ADDRESS", 0, 10), ("EMAIL_ADDRESS", 0, 10)]], ["EMAIL_ADDRESS"]
    )
    strict = dup["EMAIL_ADDRESS"]["strict"]
    assert strict is not None and strict["recall"] == 0.5 and strict["precision"] == 1.0
    wide = score.score(gold, [[("EMAIL_ADDRESS", 0, 20)]], ["EMAIL_ADDRESS"])["EMAIL_ADDRESS"]
    assert wide["overlap"] is not None and wide["overlap"]["recall"] == 0.5  # one value recalled
    pieces = [[("PHONE_NUMBER", 0, 8), ("PHONE_NUMBER", 9, 20)]]
    split = score.score([[("PHONE_NUMBER", 0, 20)]], pieces, ["PHONE_NUMBER"])["PHONE_NUMBER"]
    assert split["overlap"] is not None and split["overlap"]["precision"] == 0.5


def test_scorer_exact_match_and_skip() -> None:
    gold = [[("US_SSN", 0, 11), ("PHONE_NUMBER", 20, 35)]]
    pred = [[("US_SSN", 0, 11)]]
    full = score.score(gold, pred, ["US_SSN", "PHONE_NUMBER"])
    assert full["US_SSN"]["strict"] == {
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
        "gold": 1,
        "predicted": 1,
    }
    skipped = score.score(gold, pred, ["US_SSN", "PHONE_NUMBER"], skip=[[("US_SSN", 0, 11)]])
    assert skipped["US_SSN"] == {"strict": None, "overlap": None}  # nothing left to score
    phone = skipped["PHONE_NUMBER"]["overlap"]
    assert phone is not None and phone["recall"] == 0.0
    # Unreserved view keeps false positives: nothing gold left, one prediction → precision 0.
    preds = [[("US_SSN", 0, 11), ("US_SSN", 20, 31)]]
    fp = score.score([[("US_SSN", 0, 11)]], preds, ["US_SSN"], skip=[[("US_SSN", 0, 11)]])
    assert fp["US_SSN"]["strict"] is not None and fp["US_SSN"]["strict"]["precision"] == 0.0
    with pytest.raises(ValueError, match="gold documents"):
        score.score(gold, [], ["US_SSN"])


# T3 ---------------------------------------------------------------------------------------------
def test_committed_comparison_covers_three_tools_on_the_default_corpus() -> None:
    r = committed()
    data = corpus.generate(r["corpus"]["seed"], r["corpus"]["docs"])
    import hashlib

    assert r["corpus"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert set(r["tools"]) == {"redacto", "presidio", "scrubadub"}
    for name, tool in r["tools"].items():
        assert tool["versions"] and "missing" not in tool["versions"].values(), name
        assert set(tool["accuracy"]) == set(score.ENTITIES)
        assert tool["speed"]["analyze"]["mb_per_s"] > 0
    for key in ("cpu", "cpus", "os", "arch", "python"):
        assert r["machine"][key]
    assert r["comparison"]["speed_ratio"] > 0


# T4 ---------------------------------------------------------------------------------------------
def test_gate_passes_on_the_committed_state() -> None:
    r = committed()
    assert gate.check(r, r) == []


def test_gate_fails_each_broken_rule() -> None:
    r = committed()
    assert any("strict precision" in e for e in gate.check(r, r, min_pr=1.01))
    for mode in ("analyze", "redact", "batch4"):
        slower = copy.deepcopy(r)
        slower["tools"]["redacto"]["speed"][mode]["mb_per_s"] /= 2
        assert any(
            e.startswith(f"{mode} ") and "below committed" in e for e in gate.check(r, slower)
        )
    slow = copy.deepcopy(r)
    slow["tools"]["redacto"]["speed"]["analyze"]["mb_per_s"] /= 2
    elsewhere = copy.deepcopy(slow)
    elsewhere["fingerprint"] = "another machine"
    assert gate.check(r, elsewhere, floor=1e9) and not gate.check(r, elsewhere, floor=0.0)
    changed = copy.deepcopy(r)
    changed["corpus"]["sha256"] = "0" * 64
    assert any("corpus hash" in e for e in gate.check(r, changed))
    assert any("Presidio" in e for e in gate.check(r, r, min_ratio=1e9))
    worse = copy.deepcopy(r)
    worse["comparison"]["overlap_f1"]["EMAIL_ADDRESS"]["redacto"] = -1.0
    assert any("EMAIL_ADDRESS overlap F1" in e for e in gate.check(worse, r))


def test_gate_cli_exit_codes(tmp_path: Path) -> None:
    run = tmp_path / "run.json"
    run.write_text(COMMITTED.read_text())
    args = ["--committed", str(COMMITTED), "--run", str(run)]
    assert gate.main(args) == 0
    assert gate.main([*args, "--min-pr", "1.5"]) == 1
