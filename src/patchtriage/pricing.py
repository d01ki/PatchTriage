"""Local USD estimates using operator-supplied rates."""
import os
import re
from decimal import Decimal


def rate(name):
    value = os.getenv("PATCHTRIAGE_" + name, "")
    if not re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,9})?", value):
        raise ValueError("invalid USD rate")
    return Decimal(value)


def estimate(usage):
    if not isinstance(usage, tuple) or len(usage) != 2:
        return None
    if any(type(n) is not int or n < 0 for n in usage):
        return None
    try:
        cost = (usage[0] * rate("INPUT_USD_PER_MILLION") +
                usage[1] * rate("OUTPUT_USD_PER_MILLION")) / 1_000_000
    except ValueError:
        return None
    return format(cost, "f")
