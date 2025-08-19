"""General helpers for parsing binary protocol fields."""
from collections.abc import generator
from typing import Sequence, Literal



def parse_field(arr: Sequence[int], endianness: Literal["le", "be"] = "le") -> int:
    """Parse a sequence of bytes into an integer.

    Args:
        arr: Indexable sequence of integers (0-255) representing a big- or little-endian byte sequence.
        endianness: "le" for little-endian, "be" for big-endian.

    Returns:
        The parsed integer value.
    """
    num = 0
    generator = None
    if endianness == "be":
        generator = range(len(arr))
    elif endianness == "le":
        generator = range(len(arr) - 1, -1, -1)
    for b in generator:
        num *= 256
        num += arr[b]
    return num