"""The Python reader of the group alias table (MON-R14 data)."""

import pytest

from pqtk_harness.profiles import canonical_group


@pytest.mark.parametrize(
    ("spelling", "name"),
    [
        ("secp384r1", "secp384r1"),
        ("SECP384R1", "secp384r1"),
        ("P-384", "secp384r1"),
        ("prime256v1", "secp256r1"),
        ("SECP256R1MLKEM768", "SecP256r1MLKEM768"),
        ("x25519mlkem768", "X25519MLKEM768"),
        ("x448", "X448"),
    ],
)
def test_spellings_map_to_one_name(spelling: str, name: str) -> None:
    assert canonical_group(spelling) == name


def test_an_unknown_spelling_is_an_error() -> None:
    with pytest.raises(KeyError):
        canonical_group("P-999")
