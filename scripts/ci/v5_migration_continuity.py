"""Compare retained Debian hardening, access and recovery records offline.

The caller first verifies a signed campaign, an independent baseline pin and
the complete history. No file in this profile authorizes an SSH policy change.
"""

from __future__ import annotations

import re

if __package__:
    from . import v5_delivery_review as delivery
    from . import v5_migration_history as history
else:
    import v5_delivery_review as delivery
    import v5_migration_history as history


SCHEMA = "syswarden.migration-review.v3"
RESULT = "syswarden.migration-comparison.v3"
_EXPORTS = ("hardening", "ssh_policy", "ssh_keys", "ssh_trust")
_MAX_EXPORT = 1 << 20


def _document(records, name, pin):
    raw = records.read(name, delivery.gate.MAX_JSON_BYTES, pin)
    return delivery.gate.decode_json(raw, "continuity record")


def _baseline(records, initial, scope, used):
    baseline = _document(records, "baseline.bin", scope["baseline_sha256"])
    history._record(baseline, {
        "schema": "syswarden.deb-hardening.v1", "profile": "DEB-13", "platform": "linux/amd64",
        "host_sha256": scope["host_sha256"], "source_sha256": initial["deb_sha256"],
        "config_sha256": initial["config_sha256"],
        "unrelated_packages_sha256": initial["unrelated_packages_sha256"],
        "unrelated_config_sha256": initial["unrelated_config_sha256"],
        "ssh_hardening": "disabled", "hybrid_policy": "disabled",
    }, "ssh_selection_declared", "route_sha256", "image_sha256", *(role + "_sha256" for role in _EXPORTS))
    if type(baseline["ssh_selection_declared"]) is not bool:
        raise ValueError("ambiguous SSH selection")
    for role in (*_EXPORTS, "route", "image"):
        history._distinct(baseline[role + "_sha256"], used)
    records.read("route.bin", _MAX_EXPORT, baseline["route_sha256"])
    return baseline


def _recovery(records, facts, initial, scope, image):
    original = dict(scope, image_sha256=image, source_sha256=initial["deb_sha256"],
                    config_sha256=initial["config_sha256"])
    manifest = _document(records, "backup-manifest.bin", facts["backup_sha256"])
    history._record(manifest, dict(original, schema="syswarden.deb-backup.v1"))
    proof = _document(records, "restore.bin", facts["restore_proof_sha256"])
    history._record(proof, dict(
        original, schema="syswarden.deb-restore-test.v1", backup_sha256=facts["backup_sha256"],
        backup_verified_unix_ms=facts["backup_verified_unix_ms"],
        restore_verified_unix_ms=facts["restore_verified_unix_ms"], restore_verified=True,
    ))


def _access(records, stage, receipt, expected, baseline, used, earliest, observed):
    history._record(receipt, expected, "verified_unix_ms", "session_sha256")
    history._time(receipt["verified_unix_ms"], earliest - 1, observed)
    history._distinct(receipt["session_sha256"], used)
    records.read(stage + ".session", _MAX_EXPORT, receipt["session_sha256"])
    # Separate exports must match the independent pin even on interruption.
    # Never infer the interrupted package state from a successful session.
    for role in _EXPORTS:
        records.read(stage + "." + role, _MAX_EXPORT, baseline[role + "_sha256"])


def _installed_packages(raw):
    """Check a deliberately narrow native inventory. Preserve holds as part of the baseline."""
    required = {b"dpkg", b"openssh-server"}
    previous = b""
    if not raw.endswith(b"\n"):
        raise ValueError("incomplete Debian inventory")
    for line in raw[:-1].split(b"\n"):
        name, version, architecture, status = line.split(b"\t")
        if (not re.fullmatch(rb"[a-z0-9][a-z0-9+.-]{1,254}", name)
                or name <= previous or name in (b"syswarden", b"syswarden-base")
                or not re.fullmatch(rb"(?:[0-9]{1,10}:)?[0-9][A-Za-z0-9.+~-]{0,254}", version)
                or architecture not in (b"amd64", b"all")
                or status not in (b"install ok installed", b"hold ok installed")):
            raise ValueError("invalid or ambiguous Debian inventory")
        if architecture == b"amd64":
            required.discard(name)
        previous = name
    if required:
        raise ValueError("missing native package manager or SSH service package")


def check_ssh_service(records, campaign, preflight_pin: str) -> dict[str, int]:
    """Compare one directly enabled Debian SSH service across the signed cold boots."""
    fixed = {b"Id": b"ssh.service", b"LoadState": b"loaded", b"UnitFileState": b"enabled",
             b"ActiveState": b"active", b"SubState": b"running", b"Result": b"success",
             b"NeedDaemonReload": b"no", b"ControlPID": b"0"}
    observations = campaign["history"]["observations"]
    processes = {}
    invocations = set()
    check_restarts = False
    for row in (dict(stage="preflight", boot_sha256=observations[0]["boot_sha256"]), *observations):
        stage, boot = row["stage"], row["boot_sha256"]
        raw = records.read(stage + ".ssh-service", 4096, preflight_pin if stage == "preflight" else None)
        properties = {}
        if not raw.endswith(b"\n"):
            raise ValueError("incomplete service capture")
        for line in raw[:-1].split(b"\n"):
            name, value = line.split(b"=", 1)
            if name in properties:
                raise ValueError("ambiguous service property")
            properties[name] = value
        pid = properties.pop(b"MainPID", b"")
        invocation = properties.pop(b"InvocationID", b"")
        # The independently pinned preflight selects the extended profile.
        # Never silently drop either column on a subsequent observation.
        if stage == "preflight":
            check_restarts = b"NRestarts" in properties or b"ExecMainStartTimestampMonotonic" in properties
        started = None
        if check_restarts:
            started = properties.pop(b"ExecMainStartTimestampMonotonic", b"")
            if (properties.pop(b"NRestarts", None) != b"0" or not re.fullmatch(rb"[1-9][0-9]{0,19}", started)
                    or int(started) >= (1 << 64) - 1):
                raise ValueError("unexpected SSH service restart or incomplete timing record")
        if (properties != fixed or not re.fullmatch(rb"[1-9][0-9]{0,6}", pid) or not 1 < int(pid) < 1 << 22
                or not re.fullmatch(rb"[0-9a-f]{32}", invocation) or invocation == b"0" * 32):
            raise ValueError("unexpected SSH service state")
        # A PID can recur on a later cold boot. An invocation cannot.
        if boot not in processes:
            if invocation in invocations:
                raise ValueError("repeated service invocation across boots")
            invocations.add(invocation)
            processes[boot] = pid, invocation, started
        elif processes[boot] != (pid, invocation, started):
            raise ValueError("SSH service changed on the same boot")
    counts = dict(ssh_service_snapshots_compared=len(observations) + 1)
    if check_restarts:
        counts["ssh_restart_snapshots_compared"] = len(observations) + 1
    return counts


def _unrelated_exports(records, baseline, expectation, debian_inventory):
    # History already checks these two roles at all eight stages. Also
    # require the original bytes, including preflight and interruption.
    roles = ("unrelated_packages", "unrelated_config")
    if expectation != tuple(baseline[role + "_sha256"] for role in roles):
        raise ValueError("unexpected unrelated package or configuration baseline")
    compared = 0
    for stage in ("preflight", *history.STAGES):
        for role, pin in zip(roles, expectation, strict=True):
            data = records.read(stage + "." + role, _MAX_EXPORT, pin)
            if debian_inventory and role == "unrelated_packages":
                _installed_packages(data)
            compared += 1
    return compared


def _access_inventory(records, baseline, expectation):
    # The other two independent comparisons already bind the SSH selection,
    # policy, image and route. Require fresh route exports alongside the
    # four existing baseline exports at every retained observation.
    roles = ("hardening", "ssh_keys", "ssh_trust")
    if expectation != tuple(baseline[role + "_sha256"] for role in roles):
        raise ValueError("unexpected administrator access inventory")
    compared = 0
    for stage in ("preflight", *history.STAGES):
        records.read(stage + ".route", _MAX_EXPORT, baseline["route_sha256"])
        compared += 1
    return compared


def check_continuity(records, campaign, used: set[str], *,
                     ssh_expectation: tuple[str, str] | None = None,
                     recovery_expectation: tuple[str, str] | None = None,
                     configuration_expectation: tuple[str, str] | None = None,
                     unrelated_expectation: tuple[str, str] | None = None,
                     access_inventory: tuple[str, str, str] | None = None,
                     debian_inventory: bool = False, reporting_marker: bytes | None = None) -> dict:
    """Reserve evidence roles and count only the optional checks requested."""
    facts = campaign["history"]
    initial = facts["observations"][0]
    scope = {key: campaign[key] for key in ("host_sha256", "baseline_sha256")}
    baseline = _baseline(records, initial, scope, used)
    if ssh_expectation is not None:
        # The independent operator record distinguishes an absent choice
        # from explicit disablement even when both yield identical exports.
        selection = "disabled" if baseline["ssh_selection_declared"] else "undeclared"
        if ssh_expectation != (selection, baseline["ssh_policy_sha256"]):
            raise ValueError("unexpected administrator SSH baseline")
    image = baseline["image_sha256"]
    if recovery_expectation is not None and recovery_expectation != (image, baseline["route_sha256"]):
        raise ValueError("unexpected recovery image or access route")
    counts = {}
    if configuration_expectation is not None:
        # History checked every stage and kept the interrupted state unknown.
        # A consistent conversion can still differ from the approved one.
        original, migrated = configuration_expectation
        compared = 0
        for row in facts["observations"]:
            if row["stage"] == "interrupted":
                continue
            expected = original if row["stage"] in history.V4_STAGES else migrated
            if row["config_sha256"] != expected:
                raise ValueError("unexpected configuration transition")
            compared += 1
        counts["configuration_exports_compared"] = compared
    if debian_inventory and unrelated_expectation is None:
        raise ValueError("missing independent package inventory pin")
    if unrelated_expectation is not None:
        compared = _unrelated_exports(records, baseline, unrelated_expectation, debian_inventory)
        counts["unrelated_exports_compared"] = compared
        if debian_inventory:
            counts["debian_inventories_compared"] = compared // 2
    if access_inventory is not None:
        if ssh_expectation is None or recovery_expectation is None:
            raise ValueError("independent access and recovery pins required")
        counts["route_exports_compared"] = _access_inventory(records, baseline, access_inventory)
    _recovery(records, facts, initial, scope, image)
    common = dict(
        scope, schema="syswarden.deb-access.v1", route_sha256=baseline["route_sha256"],
        independent=True, fresh_authenticated=True, ssh_hardening="disabled",
        ssh_selection_declared=baseline["ssh_selection_declared"], hybrid_policy="disabled",
    )
    preflight = _document(records, "ssh.bin", facts["independent_ssh_proof_sha256"])
    verified = facts["independent_ssh_verified_unix_ms"]
    _access(records, "preflight", preflight,
            dict(common, stage="preflight", boot_sha256=initial["boot_sha256"]),
            baseline, used, verified, verified)

    pins = campaign["access_sha256"]
    history._record(pins, {}, *history.STAGES)
    for row in facts["observations"]:
        stage = row["stage"]
        history._distinct(pins[stage], used)
        receipt = _document(records, stage + ".access", pins[stage])
        expected = dict(common, stage=stage, boot_sha256=row["boot_sha256"],
                        evidence_sha256=row["evidence_sha256"])
        if stage in ("restored", "final_restore"):
            expected["restored_image_sha256"] = image
        _access(records, stage, receipt, expected, baseline, used,
                row["earliest_unix_ms"], row["observed_unix_ms"])
        if stage in history.V4_STAGES:
            # Original v4 exports can contain historical settings. Compare exact bytes.
            data = records.read(stage + ".config", _MAX_EXPORT, row["config_sha256"])
            if reporting_marker is not None and data.count(reporting_marker) != 1:
                raise ValueError("missing or ambiguous reporting fixture control")
    return counts
