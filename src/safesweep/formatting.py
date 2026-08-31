from __future__ import annotations

import re

UNITS = ("B", "KiB", "MiB", "GiB", "TiB", "PiB")


def format_bytes(value: int) -> str:
    amount = float(max(0, value))
    unit = UNITS[0]
    for unit in UNITS:
        if amount < 1024 or unit == UNITS[-1]:
            break
        amount /= 1024
    if unit == "B":
        return f"{int(amount)} B"
    return f"{amount:.1f} {unit}" if amount < 100 else f"{amount:.0f} {unit}"


def parse_human_bytes(value: str) -> int:
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGTPE]?i?[Bb]?)?\s*", value)
    if not match:
        return 0
    amount = float(match.group(1))
    unit = (match.group(2) or "B").upper()
    if unit.endswith("B"):
        unit = unit[:-1]
    binary = unit.endswith("I")
    if binary:
        unit = unit[:-1]
    powers = {"": 0, "K": 1, "M": 2, "G": 3, "T": 4, "P": 5, "E": 6}
    power = powers.get(unit)
    if power is None:
        return 0
    base = 1024 if binary else 1000
    return int(amount * (base**power))
