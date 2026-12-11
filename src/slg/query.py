"""Question screening and row assembly.

A question names a root, a floor on escaped attempts and a cap on rows.
Screening is strict: exactly those three keys, a root shaped like an export
name, a floor inside the documented span and a cap inside its own.  A refused
question moves nothing.

Only escaped attempts count.  The escapes column counts them per entry, the
reach column is the longest hop chain among them, entries below the floor are
dropped, and the rest come out by escapes, then by reach, then by name.
"""

from __future__ import annotations

import re

from . import Tally

_ROOT = re.compile(r"^root-[a-z]{3,4}$")

MIN_FLOOR = 0
MAX_FLOOR = 6
MIN_TAKE = 1
MAX_TAKE = 8


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if set(spec) != {"root", "min_escapes", "take"}:
        return False, "spec_keys"
    subject = spec["root"]
    if not isinstance(subject, str) or not _ROOT.match(subject):
        return False, "spec_root"
    floor = spec["min_escapes"]
    if not _is_int(floor) or not MIN_FLOOR <= floor <= MAX_FLOOR:
        return False, "spec_floor"
    take = spec["take"]
    if not _is_int(take) or not MIN_TAKE <= take <= MAX_TAKE:
        return False, "spec_take"
    return True, ""


def run(index, memo, spec, tally=None):
    """Assemble the rows for an already screened question."""
    tally = Tally() if tally is None else tally
    subject = spec.get("root", "")
    floor = spec.get("min_escapes", 0)
    take = spec.get("take", 0)
    key = (subject, floor, take)
    ready = memo.take(key)
    if ready is not None:
        return ready
    by_id = index["by_id"]
    rows = []
    for item, ids in index["groups"].get(subject, {}).items():
        tally.charge(1)
        count = 0
        peak = 0
        for rid in ids:
            tally.charge(1)
            record = by_id[rid]
            if record["verdict"] != "escaped":
                continue
            count += 1
            if record["hops"] > peak:
                peak = record["hops"]
        if count < floor:
            continue
        rows.append({"entry": item, "escapes": count, "reach": peak})
    rows.sort(key=lambda row: (-row["escapes"], -row["reach"], row["entry"]))
    rows = rows[:take]
    memo.hold(key, rows)
    return [dict(row) for row in rows]
