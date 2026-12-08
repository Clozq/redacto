"""Valid Python input never raises across the binding boundary."""

import pytest
import redacto


def test_negative_byte_index_clamps_to_zero() -> None:
    assert redacto.char_offset("hello", -5) == 0


def test_huge_byte_index_clamps_to_length() -> None:
    assert redacto.char_offset("héllo", 2**70) == 5


def test_lone_surrogate_counts_as_one_character() -> None:
    # The surrogate is 3 bytes wide (as with surrogatepass), so "b" starts at byte 4, char 2.
    assert redacto.char_offset("a\ud800b", 4) == 2
    assert redacto.char_offset("a\ud800b", 99) == 3


def test_adjacent_surrogate_halves_stay_two_characters() -> None:
    text = "\ud83d" + "\ude00" + " jane@example.com"
    [r] = redacto.analyze(text)
    assert (r.start, r.end) == (3, 19)
    assert text[r.start : r.end] == "jane@example.com"


def test_unknown_entity_names_raise() -> None:
    with pytest.raises(ValueError, match="NOT_A_TYPE"):
        redacto.analyze("x", entities=["NOT_A_TYPE"])
    with pytest.raises(TypeError):
        redacto.analyze("x", entities="EMAIL_ADDRESS")
