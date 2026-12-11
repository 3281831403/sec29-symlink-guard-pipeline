"""Link escape audit.

Stages exchange plain dicts; these shapes are the frozen contract:

    Record = {"id": int, "root": str, "entry": str, "hops": int,
              "verdict": str}
    Row    = {"entry": str, "escapes": int, "reach": int}
    Spec   = {"root": str, "min_escapes": int, "take": int}

One line is one unpack attempt: which export root it started from, which entry
under that root was opened, how many link hops it followed, and whether it
stayed inside the root or escaped.  A row is one entry on one root: how many
attempts escaped and the longest hop chain behind them.

Every stage charges abstract work units for what it touches.  A caller may hand
in a :class:`Tally`; without one the stage keeps a throw-away counter.
"""

from __future__ import annotations

__all__ = ["Tally", "OUTCOMES", "__version__"]

__version__ = "1"

OUTCOMES = (("kept", "escaped"))


class Tally:
    """Counts abstract work units charged by the stages that touch a line."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def charge(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
