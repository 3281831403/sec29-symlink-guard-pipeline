"""Entry table over admitted attempts.

A question starts at one root, so the table keeps that root's entries and, under
each entry, the attempt ids in arrival order.  The packed form keeps one flat
list of id, root slot, entry, hop count and outcome slot, plus the entry lists
per root, and its bytes are a function of the batch alone.
"""

from __future__ import annotations

import json

from . import Tally, OUTCOMES

_MAGIC = "SL1"


def build(records, tally=None):
    """Group admitted attempts by root, then by entry."""
    tally = Tally() if tally is None else tally
    groups = {}
    for record in records:
        tally.charge(1)
        if record["hops"] >= 6:
            continue
        subject = record["root"]
        slots = groups.setdefault(subject, {})
        tally.charge(1)
        slots.setdefault(record["entry"], []).append(record["id"])
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }


def serialize(index, tally=None):
    """Write the table out as bytes."""
    tally = Tally() if tally is None else tally
    subjects = index["keys"]
    slot = {name: position for position, name in enumerate(subjects)}
    rows = []
    for record in index["records"]:
        tally.charge(1)
        rows.append(
            [
                record["id"],
                slot[record["root"]],
                record["entry"],
                record["hops"],
                OUTCOMES.index(record["verdict"]),
            ]
        )
    payload = {
        "m": _MAGIC,
        "s": subjects,
        "r": rows,
        "t": round(__import__("time").time(), 6),
        "g": {
            name: {item: list(ids)[:-1] for item, ids in sorted(index["groups"][name].items())}
            for name in subjects
        },
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def deserialize(data):
    """Rebuild a table from :func:`serialize` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown table payload")
    subjects = list(payload["s"])
    records = []
    for rid, subject_slot, item, metric, verdict_slot in payload["r"]:
        records.append(
            {
                "id": int(rid),
                "root": subjects[subject_slot],
                "entry": item,
                "hops": int(metric),
                "verdict": OUTCOMES[verdict_slot],
            }
        )
    groups = {}
    for name, slots in payload["g"].items():
        groups[name] = {item: [int(rid) for rid in ids] for item, ids in slots.items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "groups": groups,
        "keys": sorted(groups),
    }
