"""Public checks for the link escape audit.

The audit is generated deterministically, so a failure is reproducible.  These
checks pin what a batch reports about itself, what a row looks like, how the
floor trims a row list, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from slg import OUTCOMES, pipeline

CORPUS = 360
BAD = 20
QUERIES = 26
CAPACITY = 7

LARGE_CORPUS = 3600
LARGE_BAD = 200
LARGE_QUERIES = 260

ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

SUBJECTS = (
    "root-etc",
    "root-var",
    "root-opt",
    "root-home",
    "root-tmp",
    "root-srv",
)
ITEMS = (
    "etc/passwd",
    "etc/shadow",
    "var/log/app.log",
    "var/spool/mail",
    "opt/agent/bin",
    "opt/render/cfg",
    "home/owner/keyfile",
    "home/guest/notes",
    "tmp/upload.part",
    "srv/www/index.html",
)
FLOORS = (0, 1, 2, 3, 4)
TAKES = (1, 2, 3, 4, 5)
CAPACITIES = (0, 1, 2, 7)

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "roots",
    "requests",
    "served",
    "memo_hits",
    "memo_misses",
    "top_roots",
    "version",
}

_SUBJECT_RE = re.compile("^root-[a-z]{3,4}$")
_ITEM_RE = re.compile("^[a-z][a-z0-9_]{2,15}(/[a-z0-9][a-z0-9._-]{2,23})+$")


def make_lines(seed, n):
    """Deterministic unpack audit: roots first, then a seeded spread."""
    rng = random.Random(seed)
    out = []
    for position in range(n):
        if position < len(SUBJECTS):
            subject = SUBJECTS[position]
        else:
            subject = rng.choice(SUBJECTS)
        item = rng.choice(ITEMS)
        verdict = "escaped" if rng.random() < 0.55 else "kept"
        out.append(",".join([
            subject,
            item,
            str(rng.randint(1, 6)),
            verdict,
        ]))
    return out


def bad_lines():
    """Twenty broken attempts, four for each refusal code."""
    return [
        "a,b,c",
        "root-etc,etc/passwd,2,escaped,x",
        "",
        "   ",
        "ROOT-ETC,etc/passwd,2,escaped",
        "root-etc2,etc/passwd,2,escaped",
        "root_etc,etc/passwd,2,escaped",
        "root-e,etc/passwd,2,escaped",
        "root-etc,etc,2,escaped",
        "root-etc,/etc/passwd,2,escaped",
        "root-etc,etc/PASSWD,2,escaped",
        "root-etc,etc//passwd,2,escaped",
        "root-etc,etc/passwd,0,escaped",
        "root-etc,etc/passwd,7,escaped",
        "root-etc,etc/passwd,x,escaped",
        "root-etc,etc/passwd,-1,escaped",
        "root-etc,etc/passwd,2,ESCAPED",
        "root-etc,etc/passwd,2,escaped_x",
        "root-etc,etc/passwd,2,dirty",
        "root-etc,etc/passwd,2,skip",
    ]


def malformed_24():
    """Twenty four broken lines spread over the five refusal codes."""
    return [
        "a,b,c",
        "root-etc,etc/passwd,2",
        "root-etc,etc/passwd,2,escaped,x",
        "",
        "  ",
        "ROOT-ETC,etc/passwd,2,escaped",
        "root-etc2,etc/passwd,2,escaped",
        "root_etc,etc/passwd,2,escaped",
        "root-e,etc/passwd,2,escaped",
        "root-homepage,etc/passwd,2,escaped",
        "root-etc,etc,2,escaped",
        "root-etc,/etc/passwd,2,escaped",
        "root-etc,etc/PASSWD,2,escaped",
        "root-etc,etc//passwd,2,escaped",
        "root-etc,etc/,2,escaped",
        "root-etc,etc/passwd,0,escaped",
        "root-etc,etc/passwd,7,escaped",
        "root-etc,etc/passwd,x,escaped",
        "root-etc,etc/passwd, 2,escaped",
        "root-etc,etc/passwd,2,ESCAPED",
        "root-etc,etc/passwd,2,escaped_x",
        "root-etc,etc/passwd,2,dirty",
        "root-etc,etc/passwd,2,",
        "root-etc,etc/passwd,2,escaped.",
    ]


def batch_with_rejects(seed, total, bad):
    good = make_lines(seed, total - bad)
    half = len(good) // 2
    noisy = bad_lines() * (bad // len(bad_lines()))
    return good[:half] + noisy + good[half:]


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split(",")
        if len(parts) != 4:
            continue
        subject, item, metric_text, verdict = parts
        if not _SUBJECT_RE.match(subject):
            continue
        if not _ITEM_RE.match(item):
            continue
        if not metric_text.isdigit() or not 1 <= int(metric_text) <= 6:
            continue
        if verdict not in OUTCOMES:
            continue
        records.append(
            {
                "id": len(records),
                "root": subject,
                "entry": item,
                "hops": int(metric_text),
                "verdict": verdict,
            }
        )
    return records


def reference_rows(records, spec):
    """Independent answer to one question, from records only."""
    groups = {}
    for record in records:
        if record["root"] != spec["root"]:
            continue
        slot = groups.setdefault(record["entry"], {"count": 0, "peak": 0})
        if record["verdict"] != "escaped":
            continue
        slot["count"] += 1
        if record["hops"] > slot["peak"]:
            slot["peak"] = record["hops"]
    rows = [
        {"entry": item, "escapes": slot["count"], "reach": slot["peak"]}
        for item, slot in groups.items()
        if slot["count"] >= spec["min_escapes"]
    ]
    rows.sort(key=lambda row: (-row["escapes"], -row["reach"], row["entry"]))
    return rows[: spec["take"]]


def spec_at(subject, floor, take):
    return {"root": subject, "min_escapes": floor, "take": take}


def make_specs(seed, n, take=None):
    rng = random.Random(seed)
    out = []
    for _ in range(n):
        out.append(spec_at(rng.choice(SUBJECTS), rng.choice(FLOORS),
                           take if take is not None else rng.choice(TAKES)))
    return out


def f1(got, want):
    got_items = {row["entry"] for row in got}
    want_items = {row["entry"] for row in want}
    if not want_items:
        return 1.0 if not got_items else 0.0
    if not got_items:
        return 0.0
    common = len(got_items & want_items)
    if not common:
        return 0.0
    precision = common / len(got_items)
    recall = common / len(want_items)
    return 2 * precision * recall / (precision + recall)


BAD_SPECS = [
    "not a question",
    None,
    9,
    {},
    {"root": SUBJECTS[0], "min_escapes": 1},
    {"root": SUBJECTS[0], "min_escapes": 1, "take": 3, "entry": 1},
    {"root": "", "min_escapes": 1, "take": 3},
    {"entry": SUBJECTS[0], "min_escapes": 1, "take": 3},
    {"root": SUBJECTS[0].upper(), "min_escapes": 1, "take": 3},
    {"root": SUBJECTS[0], "min_escapes": -1, "take": 3},
    {"root": SUBJECTS[0], "min_escapes": 6 + 1, "take": 3},
    {"root": SUBJECTS[0], "min_escapes": 1, "take": 0},
    {"root": SUBJECTS[0], "min_escapes": 1, "take": 8 + 1},
    {"root": SUBJECTS[0], "min_escapes": True, "take": 3},
]



def test_batch_counts_taken_and_refused_lines():
    lines = make_lines(11, 48) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 48
    assert report["rejected"] == BAD
    assert report["records"] == 48
    assert sum(report["reject_reasons"].values()) == BAD


def test_row_shape_and_ranking():
    lines = make_lines(12, 240)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(SUBJECTS[0], 1, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    rows = answer["rows"]
    assert isinstance(rows, list)
    assert rows
    assert len(rows) <= 5
    for row in rows:
        assert set(row) == {"entry", "escapes", "reach"}
        assert isinstance(row["escapes"], int) and not isinstance(row["escapes"], bool)
        assert isinstance(row["reach"], int)
        assert row["escapes"] >= 1
        assert row["reach"] >= 1
    assert [(row["entry"], row["escapes"], row["reach"]) for row in rows] == [
        (row["entry"], row["escapes"], row["reach"]) for row in reference_rows(reference, spec)
    ]
    order = [(-row["escapes"], -row["reach"], row["entry"]) for row in rows]
    assert order == sorted(order)


def test_floor_narrows_the_row_list():
    lines = make_lines(13, 200)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    for floor in FLOORS:
        spec = spec_at(SUBJECTS[1], floor, 8)
        got = pipeline.ask(state, spec)["rows"]
        assert got == reference_rows(reference, spec), floor
        assert all(row["escapes"] >= floor for row in got), floor


def test_refused_lines_stay_out_of_the_table():
    good = make_lines(14, 32)
    lines = good[:16] + bad_lines() + good[16:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 32
    assert report["rejected"] == BAD
    assert report["records"] == 32
    assert len(state["index"]["records"]) == 32


def test_summary_columns():
    lines = make_lines(15, 64)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 64
    assert isinstance(report["top_roots"], list)
    assert len(report["top_roots"]) <= 3
    assert json.loads(pipeline.text(state)) == report
