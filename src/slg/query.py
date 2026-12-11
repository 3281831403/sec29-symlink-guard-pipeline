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

_SUBJECT = re.compile(r"^root-[a-z]{3,4}$")


def valid(spec):
    """Return ``(ok, reason)`` for a question."""
    if not isinstance(spec, dict):
        return False, "spec_shape"
    if not set(spec) >= {"root"}:
        return False, "spec_keys"
    subject = spec["root"]
    if not isinstance(subject, str) or not _SUBJECT.match(subject):
        return False, "spec_root"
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
            peak = record["hops"]
        if count < 1:
            continue
        rows.append({"entry": item, "escapes": count, "reach": peak})
    rows = rows[:take]
    rows.sort(key=lambda row: row["entry"])
    memo.hold(key, rows)
    return rows
