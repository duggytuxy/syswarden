"""Check stable channel continuity offline.

The caller must independently pin both records and supply a trusted clock.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import re

if __package__:
    from . import native_package_identity_evidence as identity
else:
    import native_package_identity_evidence as identity


SCHEMA = "syswarden-origin-channel/v1"
MAX_BYTES = 4096
MAX_CHECKPOINTS = 64
MAX_RELEASES = 8


@dataclass(frozen=True)
class Channel:
    release: str
    commit: str
    inventory_sha256: str
    sequence: int
    issued_at: int
    expires_at: int


def _validate(channel: Channel) -> tuple[int, ...]:
    if type(channel) is not Channel or type(channel.release) is not str:
        raise ValueError("invalid channel record or release")
    try:
        identity.identity_coordinates(channel.release)
    except identity.IdentityEvidenceError as exc:
        raise ValueError("expected a canonical v5 release") from exc
    if (type(channel.commit) is not str or not identity.COMMIT.fullmatch(channel.commit)
            or channel.commit == "0" * 40):
        raise ValueError("invalid channel commit")
    if (type(channel.inventory_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", channel.inventory_sha256)
            or channel.inventory_sha256 == "0" * 64):
        raise ValueError("invalid channel inventory digest")
    if type(channel.sequence) is not int or not 1 <= channel.sequence < 2**63:
        raise ValueError("invalid channel sequence")
    if (type(channel.issued_at) is not int or type(channel.expires_at) is not int
            or not 0 < channel.issued_at < channel.expires_at <= 253402300799
            or channel.expires_at - channel.issued_at > 86400):
        raise ValueError("invalid channel validity interval")
    return tuple(map(int, channel.release[1:].split(".")))


def canonical(channel: Channel) -> bytes:
    _validate(channel)
    record = {"schema": SCHEMA, "channel": "stable", **asdict(channel)}
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("ascii")


def decode(raw: bytes) -> Channel:
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_BYTES:
        raise ValueError("invalid channel input or size")
    try:
        record = json.loads(raw.decode("ascii"))
        if not isinstance(record, dict) or record.pop("schema") != SCHEMA or record.pop("channel") != "stable":
            raise ValueError("unexpected channel schema or name")
        channel = Channel(**record)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("invalid stable channel document") from None
    # Exact bytes also reject duplicate keys and alternate JSON encodings.
    if canonical(channel) != raw:
        raise ValueError("noncanonical channel document")
    return channel


def _check_sequence(previous: Channel | None, candidate: Channel) -> None:
    version = _validate(candidate)
    if previous is None:
        if candidate.sequence != 1:
            raise ValueError("first channel sequence must be one")
        return
    prior_version = _validate(previous)
    if candidate == previous:
        return
    if candidate.sequence != previous.sequence + 1 or candidate.issued_at <= previous.issued_at:
        raise ValueError("channel sequence or issuance did not advance correctly")
    if version < prior_version:
        raise ValueError("channel release regressed")
    if version == prior_version:
        if candidate.commit != previous.commit or candidate.inventory_sha256 != previous.inventory_sha256:
            raise ValueError("existing release changed its commit or inventory")
    elif candidate.commit == previous.commit or candidate.inventory_sha256 == previous.inventory_sha256:
        raise ValueError("new release reused the prior commit or inventory")


def check_transition(previous: Channel | None, candidate: Channel, now: int) -> None:
    """Check a live candidate against the last accepted record, which may have expired."""
    _check_sequence(previous, candidate)
    if type(now) is not int or not candidate.issued_at <= now < candidate.expires_at:
        raise ValueError("channel is not current")


def retained(history: list[Channel], candidate: Channel, now: int) -> list[Channel]:
    """Check every checkpoint from sequence one and retain one binding per release."""
    if type(history) is not list or not 1 <= len(history) <= MAX_CHECKPOINTS:
        raise ValueError("missing or excessive channel history")
    previous = None
    for record in history:
        # Expired checkpoints prove continuity only. Replay is valid solely
        # for the live candidate, never as an extra historical checkpoint.
        _check_sequence(previous, record)
        if record == previous:
            raise ValueError("duplicate checkpoint")
        previous = record
    check_transition(previous, candidate, now)
    if candidate.sequence > MAX_CHECKPOINTS:
        raise ValueError("the resulting history exceeds the restore bound")
    releases = {item.release: item for item in [*history, candidate]}
    if (len(releases) > MAX_RELEASES
            or len({item.commit for item in releases.values()}) != len(releases)
            or len({item.inventory_sha256 for item in releases.values()}) != len(releases)):
        raise ValueError("excessive or reused release bindings")
    return list(releases.values())
