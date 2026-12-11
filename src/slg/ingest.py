"""Intake for the unpack audit.

One attempt is four comma separated facts: root, entry, hop count and outcome.
The root is a short export name, the entry is a two segment relative path, the
hop count is one to six and the outcome is ``kept`` or ``escaped``.

An attempt is taken whole or refused under the first rule it broke; a refused
attempt never reaches the table.
"""

from __future__ import annotations

import re

from . import Tally, OUTCOMES

_SUBJECT = re.compile(r"^root-[a-z]{3,4}$")
_ITEM = re.compile(r"^[a-z][a-z0-9_]{2,15}(/[a-z0-9][a-z0-9._-]{2,23})+$")


def read(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``."""
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.charge(1)
        parts = line.strip().split(",")
        if len(parts) != 4:
            refuse("bad_shape")
            continue
        subject, item, metric_text, verdict = parts
        if not _SUBJECT.match(subject):
            refuse("bad_root")
            continue
        if not _ITEM.match(item):
            refuse("bad_item")
            continue
        if not metric_text.isdigit():
            refuse("bad_hops")
            continue
        metric = int(metric_text)
        if metric < 1 or metric > 6:
            refuse("bad_hops")
            continue
        if verdict not in OUTCOMES:
            refuse("bad_verdict")
            continue
        tally.charge(2)
        records.append(
            {
                "id": len(records),
                "root": subject,
                "entry": item,
                "hops": metric,
                "verdict": verdict,
            }
        )
    return records, refused
