"""Cross-check selected links in the two native RPM cold returns.

The independent reviewer still verifies the complete native directories,
session authority and scriptlet bodies. This reader cannot authorize a boot.
"""

from __future__ import annotations

import base64
import hashlib
import re

if __package__:
    from . import v5_delivery_review as delivery
    from . import v5_migration_seal as seal
    from .v5_migration_history import _record
else:
    import v5_delivery_review as delivery
    import v5_migration_seal as seal
    from v5_migration_history import _record


_JOURNAL = {
    "execution-plan.json", "execution-approval.json", "stopped-target-approval.json",
    "stopped-helper-volume.json", "armed.json", "native-started.json",
    "native-hook-pre-install.json", "native-hook-post-install.json",
    "native-hook-pre-remove.json", "native-hook-post-remove.json", "native-result.json",
    "resources-closed.json", "native-output.log", "stopped-dnf4-resolved.json",
    "stopped-dnf4-pre-transaction.json",
}
_PHASES = (("candidate", "pre-install"), ("candidate", "post-install"),
           ("source", "pre-remove"), ("source", "post-remove"))


def _fields(record, **expected):
    # The full native preparation and plan are inspected under separate custody.
    if type(record) is not dict or any(type(record.get(key)) is not type(value)
                                      or record[key] != value for key, value in expected.items()):
        raise ValueError("inconsistent native RPM record")


def _controller(closure, ordinary, before, returned, stopped, source, reviewer):
    """Match the native upgrade challenge to this boot, plan and pending digest."""
    request = closure["controller_request"]
    response = closure["controller_response"]
    cold = delivery._require_pin(ordinary["cold_protection_sha256"])
    if (type(request) is not str or len(request) > 1024 or not request.endswith("\n")
            or type(response) is not str or not re.fullmatch(r"[a-f0-9]{64} [a-f0-9]{128}\n", response)):
        raise ValueError("invalid native controller transcript")
    challenge = request[:-1].split(":")
    if challenge[:-1] != [
        "syswarden-local-rpm-rescue-return/v1", "return", before["host_sha256"],
        before["root_filesystem_sha256"], returned["boot_sha256"], source, returned["rpm_sha256"],
        stopped["stopped_scope_sha256"], returned["execution_sha256"], returned["pending_sha256"], cold,
    ]:
        raise ValueError("unmatched cold return")
    delivery._require_pin(challenge[-1])
    key = bytes.fromhex(response[:64])
    delivery._match(key, ordinary["controller_session_sha256"])
    public = seal._ED25519 + key
    if hashlib.sha256(public).hexdigest() == reviewer:
        raise ValueError("a controller cannot review its own return")
    seal._verify_signature(request.encode("ascii"), bytes.fromhex(response[65:-1]), public)


def check_return(inputs: dict[str, bytes], before: dict, stopped: dict, returned: dict, *,
                 cli: str, reviewer: str) -> None:
    """Compare the original record bytes. Never reconstruct native approvals."""
    def read(name, limit):
        raw = inputs[name]
        if len(raw) > limit:
            raise ValueError("oversized native record")
        return delivery.gate.decode_json(raw, "private native record")

    source, candidate = before["rpm_sha256"], returned["rpm_sha256"]
    ordinary = read("ordinary", 32768)
    _fields(ordinary, schema="syswarden-rpm-rescue-preparation/v5", source_runtime_mode="inactive",
            execution_authorized=False, runtime_activation_pending=True,
            required_boot_sequence=["ordinary", "stopped-target-rescue", "cold-return"])
    if "repair" in ordinary or "repair_authority_sha256" in ordinary["native"]:
        raise ValueError("unexpected repair in an upgrade")
    _record(ordinary["machine"], {"machine_sha256": before["host_sha256"],
                                  "root_filesystem_sha256": before["root_filesystem_sha256"],
                                  "boot_sha256": before["boot_sha256"]})
    _fields(ordinary["native"], candidate_cli_sha256=cli)
    for role, row in (("source", before), ("candidate", returned)):
        item = ordinary["native"][role]
        _fields(item, version=row["release"])
        _fields(item["artifact"], package_name="syswarden", format="rpm", os="linux", architecture="amd64",
                filename="syswarden-" + row["release"][1:] + "-1.x86_64.rpm", sha256=row["rpm_sha256"])

    scope = read("stopped-scope", 32768)
    _fields(scope, schema="syswarden-rpm-rescue-scope-check/v3", execution_authorized=False,
            ordinary_sha256=stopped["ordinary_sha256"], rescue_boot_sha256=stopped["boot_sha256"])
    if type(scope["scriptlets"]) is not list:
        raise ValueError("invalid scriptlet list")
    for item, (role, phase) in zip(scope["scriptlets"], _PHASES, strict=True):
        _record(item, {"role": role, "phase": phase}, "sha256")
        delivery._require_pin(item["sha256"])

    plan = read("execution", 1 << 20)
    _fields(plan, schema="syswarden-native-update-execution/v1", mode="stopped-target",
            package_name="syswarden", format="rpm", source_artifact_sha256=source,
            candidate_artifact_sha256=candidate, candidate_cli_sha256=cli, runtime_activation_pending=True)
    pending = read("pending", 32768)
    _record(pending, {
        "schema": "syswarden-rpm-rescue-pending/v1", "execution": returned["execution_sha256"],
        "ordinary_sha256": stopped["ordinary_sha256"], "rescue_boot_sha256": stopped["boot_sha256"],
        "scope_sha256": stopped["stopped_scope_sha256"], "candidate_sha256": candidate,
    }, "files")
    _record(pending["files"], {"execution-plan.json": returned["execution_sha256"]}, *_JOURNAL)
    for digest in pending["files"].values():
        delivery._require_pin(digest)
    closure = read("closure", 65536)
    _record(closure, {
        "schema": "syswarden-rpm-rescue-return-closed/v1", "mode": "stopped-target",
        "execution_sha256": returned["execution_sha256"], "pending_sha256": returned["pending_sha256"],
        "ordinary_review": base64.b64encode(inputs["ordinary"]).decode("ascii"),
        "cold_protection_sha256": ordinary["cold_protection_sha256"], "runtime_activation_pending": True,
    }, "controller_request", "controller_response")
    _controller(closure, ordinary, before, returned, stopped, source, reviewer)
