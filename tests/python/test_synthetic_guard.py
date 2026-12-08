from pathlib import Path

from synthetic_guard import find_real_values, fixture_files, is_reserved, is_synthetic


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


def test_flags_non_synthetic_values_of_every_kind(tmp_path: Path) -> None:
    planted = tmp_path / "planted.txt"
    # Assembled at runtime so this source file stays clean.
    values = [
        "4" + "5" * 3 + " " + "1234 5678 9010",  # not a test card (and fails Luhn → not found)
        "212-" + "867" + "-5309",  # NANP outside 555-01xx
        "8.8." + "8.8",  # public IP
        "AKIA" + "Q" * 16,  # key without FAKE/EXAMPLE
    ]
    planted.write_text("\n".join(values) + "\n")
    hits = find_real_values([planted])
    kinds = sorted(h.split(": ", 1)[1].split()[0] for h in hits)
    assert kinds == ["API_KEY", "IP_ADDRESS", "PHONE_NUMBER"]


def test_synthetic_ranges_pass() -> None:
    assert is_synthetic("PHONE_NUMBER", "+1 212-555-0123")
    assert is_synthetic("CREDIT_CARD", "4111 1111 1111 1111")
    assert is_synthetic("IP_ADDRESS", "2001:db8::1")
    assert is_synthetic("US_SSN", "987-65-4320")
    assert not is_synthetic("IP_ADDRESS", ".".join(["1"] * 4))
    # Ten digits after a `+` carry a country code; so 555-01 there is no NANP fiction.
    assert not is_synthetic("PHONE_NUMBER", "+" + "23 7555 0119")
