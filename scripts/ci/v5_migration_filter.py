"""Compare historical firewall samples in an independently pinned migration record.

The caller supplies the approved stage windows and binds the private evidence
to the observed system. This check neither runs probes nor attests live policy.
"""

from __future__ import annotations

import hashlib
import re


_STAGES = ("recovered", "reloaded", "rebooted", "repeated")
_CHECKS = {"blocked", "allowed", "administrator"}
_MAX_UNIX_MS = 253402300799999
_LIFETIME_MS = 30_000
_MAX_RECEIPT_BYTES = 512

# Accept only the all-matched subset of contracts/v5.EncodeNativeForward.
# Match the original ASCII bytes in field order without normalizing JSON.
_MATCHED = re.compile(
    r'\{"schema":"syswarden\.enforcement\.v2","scope":"nft-input-ingress-forward",'
    r'"captured_unix_ms":([1-9][0-9]{0,14}),"generation":([1-9][0-9]{0,9}),'
    r'"input":"matched","ingress":"matched","forward":"matched"\}'
)


def _require(ok: bool) -> None:
    if not ok:
        raise ValueError("invalid historical firewall sample")


def _receipt(wire: str, earliest: int, observed: int) -> str:
    _require(type(wire) is str and 0 < len(wire) <= _MAX_RECEIPT_BYTES and wire.isascii())
    match = _MATCHED.fullmatch(wire)
    _require(match is not None)
    captured, generation = map(int, match.groups())
    _require(earliest <= captured <= observed and generation < 1 << 32)
    return hashlib.sha256(wire.encode("ascii")).hexdigest()


def _observations(family: dict, seen: set[str]) -> None:
    _require(type(family) is dict and family.keys() == _CHECKS)
    for check in family.values():
        _require(type(check) is dict and check.keys() == {"result", "evidence_sha256"}
                 and type(check["result"]) is str and check["result"] == "passed")
        digest = check["evidence_sha256"]
        _require(type(digest) is str and re.fullmatch("[0-9a-f]{64}", digest) is not None
                 and digest != "0" * 64 and digest not in seen)
        seen.add(digest)


def check_filters(filters: list, stages: list[tuple[str, int, int]], *,
                  reserved: frozenset[str] = frozenset()) -> None:
    """Require four ordered receipts and distinct dual-stack evidence references."""
    _require(type(filters) is list and type(stages) is list
             and len(filters) == len(stages) == len(_STAGES))
    seen = set(reserved)
    previous = 0
    for name, row, window in zip(_STAGES, filters, stages, strict=True):
        _require(type(window) is tuple and len(window) == 3)
        stage, earliest, observed = window
        # The trusted lower bound starts the clock even for a later capture.
        _require(type(stage) is str and stage == name
                 and type(earliest) is int and type(observed) is int
                 and previous < earliest <= observed <= _MAX_UNIX_MS
                 and observed - earliest < _LIFETIME_MS)
        _require(type(row) is dict and row.keys() == {"stage", "receipt", "ipv4", "ipv6"}
                 and type(row["stage"]) is str and row["stage"] == name)
        digest = _receipt(row["receipt"], earliest, observed)
        _require(digest not in seen)
        seen.add(digest)
        for family in ("ipv4", "ipv6"):
            _observations(row[family], seen)
        previous = observed
