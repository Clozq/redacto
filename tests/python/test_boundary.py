"""Valid Python input never raises across the binding boundary."""

import redacto


def test_negative_byte_index_clamps_to_zero() -> None:
    assert redacto.char_offset("hello", -5) == 0


def test_huge_byte_index_clamps_to_length() -> None:
    assert redacto.char_offset("héllo", 2**70) == 5


def test_lone_surrogate_counts_as_one_character() -> None:
    # The surrogate is 3 bytes wide (as with surrogatepass), so "b" starts at byte 4, char 2.
    assert redacto.char_offset("a\ud800b", 4) == 2
    assert redacto.char_offset("a\ud800b", 99) == 3
