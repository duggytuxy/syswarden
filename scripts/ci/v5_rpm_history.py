"""Compare a declared standard RPM upgrade history on AlmaLinux 10.2.

Pins and the review clock come from the caller. These checks do not authorize
a transaction, authenticate the records or establish that a historical RPM
can use the cooperative rescue path. No host or package is accessed here.
"""

from __future__ import annotations

if __package__:
    from .v5_migration_history import _distinct, _record, _same, _time
else:
    from v5_migration_history import _distinct, _record, _same, _time


SCHEMA = "syswarden.rpm-migration-history.v1"
SOURCE = "v4.10.4"
TARGET = "v5.00.0"
PROFILE = "RPM-A10"
STAGES = ("initial", "interrupted", "offline_recovery", "recovered", "reloaded",
          "rebooted", "restored", "repeat_rescue", "repeated", "final_restore")
V4_STAGES = ("initial", "restored", "final_restore")
V5_STAGES = ("recovered", "reloaded", "rebooted", "repeated")
_RESCUE = ("interrupted", "offline_recovery", "repeat_rescue")
_BOOTS = (("initial",), ("interrupted", "offline_recovery"), ("recovered", "reloaded"),
          ("rebooted",), ("restored",), ("repeat_rescue",), ("repeated",), ("final_restore",))
_MAX_UNIX_MS = 253402300799999
_PREREQUISITE_TIMES = ("independent_ssh_verified_unix_ms", "backup_verified_unix_ms",
                       "restore_verified_unix_ms")
PREREQUISITES = {
    "ssh.bin": "independent_ssh_proof_sha256",
    "backup-manifest.bin": "backup_sha256",
    "restore.bin": "restore_proof_sha256",
    **{prefix + name + ".bin": (prefix + name).replace("-", "_") + "_sha256"
       for prefix in ("", "repeat-")
       for name in ("approval", "ordinary", "stopped-scope", "execution", "pending", "closure")},
}
_PRESERVED = ("root_filesystem_sha256", "unrelated_packages_sha256",
              "unrelated_reasons_sha256", "unrelated_config_sha256")
_LIVE = ("unrelated_services_sha256", "unrelated_firewall_sha256")


def _approval(history, prefix, host, source, package, now_ms):
    """Bind each limited approval to this target and this exact archive pair."""
    approval = history[prefix + "authorization"]
    _record(approval, {
        "host_sha256": host, "source_sha256": source, "package_sha256": package,
        "approval_sha256": history[prefix + "approval_sha256"],
        "maintenance_authorized": True, "reboot_authorized": True,
        "operation": "repeat" if prefix else "upgrade_and_recover",
    }, "approved_unix_ms", "expires_unix_ms", "ordinary_approved_unix_ms", "stopped_approved_unix_ms")
    start = _time(approval["approved_unix_ms"], 0, now_ms)
    end = _time(approval["expires_unix_ms"], start, _MAX_UNIX_MS)
    return start, end


def _before_rescue(history, prefix, previous, now_ms):
    # A maintenance window alone does not approve the two native reviews.
    approval = history[prefix + "authorization"]
    ordinary = _time(approval["ordinary_approved_unix_ms"], previous, now_ms)
    return _time(approval["stopped_approved_unix_ms"], ordinary, now_ms)


def _outcome(history, stage, source, package):
    if stage in V4_STAGES:
        state = dict(status="verified", release=SOURCE, rpm_sha256=source)
        if stage != "initial":
            state["restored_from_sha256"] = history["backup_sha256"]
        return state

    prefix = "repeat_" if stage in ("repeat_rescue", "repeated") else ""
    if stage in _RESCUE:
        # No installed identity, effective configuration or live target checks
        # can be inferred from an interruption or a pending cold return.
        state = dict(status="interrupted" if stage == "interrupted" else "pending_return",
                     release=None, rpm_sha256=None, config_sha256=None,
                     attempted_rpm_sha256=package, target_stopped=True,
                     network_isolated=True, exclusive_disk_custody=True,
                     ordinary_sha256=history[prefix + "ordinary_sha256"],
                     stopped_scope_sha256=history[prefix + "stopped_scope_sha256"],
                     incoming_action="upgrade", outgoing_action="upgraded")
        if stage == "interrupted":
            return state
        state["scriptlets_verified"] = True
    else:
        state = dict(status="verified", release=TARGET, rpm_sha256=package,
                     retired_reporting_active=False)
        if stage not in ("recovered", "repeated"):
            return state
        state["closure_sha256"] = history[prefix + "closure_sha256"]
    state.update(execution_sha256=history[prefix + "execution_sha256"],
                 pending_sha256=history[prefix + "pending_sha256"])
    return state


def check_history(history: dict, *, source_sha256: str, package_sha256: str,
                  baseline_sha256: str, host_sha256: str, now_ms: int) -> list[tuple[str, int, int]]:
    """Return only the four cold or running v5 observation windows."""
    _time(now_ms, 0, _MAX_UNIX_MS)
    _record(history, {
        "schema": SCHEMA, "platform": "linux/amd64", "profile": PROFILE,
        "distribution": "almalinux", "distribution_version": "10.2",
        "package": "syswarden", "installation": "standard", "mode": "stopped-target",
        "source": SOURCE, "target": TARGET,
    }, "authorization", "repeat_authorization", "observations",
        *PREREQUISITES.values(), *_PREREQUISITE_TIMES)
    used = set()
    for pin in (source_sha256, package_sha256, baseline_sha256, host_sha256):
        _distinct(pin, used)
    for key in PREREQUISITES.values():
        _distinct(history[key], used)
    previous, expires = _approval(history, "", host_sha256, source_sha256, package_sha256, now_ms)
    repeat, repeat_expires = _approval(history, "repeat_", host_sha256, source_sha256, package_sha256, now_ms)
    if repeat < expires:
        raise ValueError("overlapping RPM authorizations")
    for key in _PREREQUISITE_TIMES:
        previous = _time(history[key], previous, now_ms)

    observations = history["observations"]
    if type(observations) is not list or len(observations) != len(STAGES):
        raise ValueError("incomplete RPM history")
    rows = {}
    windows = []
    origin = None
    prefix = ""
    for stage, row in zip(STAGES, observations, strict=True):
        if stage == "interrupted":
            previous = _before_rescue(history, "", previous, now_ms)
        elif stage == "repeat_rescue":
            # The first window covers the entire first restore. Only the new
            # approval can authorize another rescue and a second cold restore.
            prefix = "repeat_"
            expires = repeat_expires
            previous = _before_rescue(history, prefix, repeat, now_ms)
        expected = {
            "stage": stage, "host_sha256": host_sha256, "baseline_sha256": baseline_sha256,
            "approval_sha256": history[prefix + "approval_sha256"],
            "selinux": "enforcing", "retired_reporting_in_logs": False,
            **_outcome(history, stage, source_sha256, package_sha256),
        }
        if origin is not None:
            expected["origin_sha256"] = origin
        extra = ()
        if stage not in _RESCUE:
            expected.update(independent_ssh=True, ssh_denial_verified=True, cron_verified=True)
            extra = ("config_sha256", *_LIVE)
        _record(row, expected, "earliest_unix_ms", "observed_unix_ms",
                "evidence_sha256", "boot_sha256", *_PRESERVED, *extra)
        origin = row["evidence_sha256"]
        _distinct(origin, used)
        earliest = _time(row["earliest_unix_ms"], previous, now_ms)
        previous = _time(row["observed_unix_ms"], earliest, min(now_ms, expires - 1))
        if stage in V5_STAGES:
            windows.append((stage, earliest, previous))
        rows[stage] = row

    for group in _BOOTS:
        _same(rows, group, "boot_sha256", used)
    for key in _PRESERVED:
        _same(rows, STAGES, key, used)
    for key in _LIVE:
        _same(rows, V4_STAGES + V5_STAGES, key, used)
    _same(rows, V4_STAGES, "config_sha256", used)
    _same(rows, V5_STAGES, "config_sha256", used)
    return windows
