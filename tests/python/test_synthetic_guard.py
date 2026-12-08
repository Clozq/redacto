from pathlib import Path

from synthetic_guard import find_real_values, fixture_files, is_reserved


def test_repo_fixtures_hold_only_synthetic_values(root: Path) -> None:
    files = fixture_files(root)
    assert files, "expected at least the golden files"
    assert find_real_values(files) == []


def test_flags_a_planted_real_looking_email(tmp_path: Path) -> None:
    planted = tmp_path / "planted.jsonl"
    # Built at runtime so this source file holds no real-looking address itself.
    planted.write_text('{"input": "mail ' + "jane.doe" + "@" + "gmail.com" + '"}\n')
    hits = find_real_values([planted])
    assert len(hits) == 1 and "gmail.com" in hits[0]


def test_reserved_domains_pass() -> None:
    for d in ["example.com", "mail.example.org", "corp.invalid", "x.test", "localhost"]:
        assert is_reserved(d), d
    assert not is_reserved("example.co")
