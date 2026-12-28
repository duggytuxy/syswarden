"""Rehearse the source inventory for one proposed main-line change, offline."""

from __future__ import annotations

import argparse
from collections import Counter
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

if __package__:
    from . import retired_reporting_inventory as retirement, v5_acceptance
else:
    import retired_reporting_inventory as retirement
    import v5_acceptance


MODULES = frozenset({
    "go.work", "scripts/gosecscan/go.mod", "scripts/versionctl/go.mod",
    "src/core/syswarden-cli/go.mod", "src/core/syswarden-core/go.mod",
    "src/core/syswarden-tui/go.mod",
})
# Count the declarations as well as their values. Dropping one from a job
# must not make the remaining pins appear consistent.
WORKFLOWS = {
    f".github/workflows/{name}.yml": count for name, count in {
        "auto-versioning": 1, "candidate-update-bundle": 1,
        "native-release-evidence": 1, "package": 1, "release-ivv": 1,
        "release-ivv-v4101": 1, "release-ivv-v4102": 1,
        "release-ivv-v4103": 1, "release-ivv-v4104": 1,
        "release-manager": 3, "release-qualification": 2, "security-audit": 4,
    }.items()
}
BUILDER = "build_packages.sh"
MAX_FILES = 10_000
MAX_BYTES = 128 << 20
MAX_FILE = 8 << 20
MAX_COMMIT = 1 << 20


def _git(repository, *args, data=None):
    return subprocess.run(
        ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
        cwd=repository, check=True, input=data, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, timeout=60,
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_NO_LAZY_FETCH": "1",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
    ).stdout


def _inventory(repository, commit):
    raw = _git(repository, "ls-tree", "--full-tree", "-rlz", commit)
    if not raw.endswith(b"\0") or not 1 <= raw.count(b"\0") <= MAX_FILES:
        raise ValueError("invalid tree size")
    entries = {}
    total = 0
    for row in raw[:-1].split(b"\0"):
        header, name = row.decode("utf-8").split("\t", 1)
        mode, kind, oid, size = header.split()
        if (mode not in ("100644", "100755") or kind != "blob"
                or not re.fullmatch("[0-9a-f]{40}", oid) or not size.isdecimal()
                or not name or not name.isprintable() or name in entries):
            raise ValueError("invalid source entry")
        total += int(size)
        if int(size) > MAX_FILE or total > MAX_BYTES:
            raise ValueError("source exceeds review budget")
        entries[name] = (mode, oid, int(size))
    return entries


def _blobs(repository, entries):
    # Object IDs come only from the bounded tree above. No checkout, filters,
    # package scripts, candidate tools or untrusted filenames are executed.
    request = "".join(oid + "\n" for _, oid, _ in entries.values()).encode()
    data = _git(repository, "cat-file", "--batch", data=request)
    offset = 0
    for name, (mode, oid, size) in entries.items():
        header = f"{oid} blob {size}\n".encode()
        start = offset + len(header)
        end = start + size
        if data[offset:start] != header or data[end:end + 1] != b"\n":
            raise ValueError("incomplete blob inventory")
        yield name, mode, data[start:end]
        offset = end + 1
    if offset != len(data):
        raise ValueError("unexpected blob data")


def _compiler_lines(data):
    """Keep declarations and checks in order, including repeated build environments."""
    return [line for line in data.splitlines()
            if any(key in line for key in (b"GOTOOLCHAIN", b"GOENV", b"GOEXPERIMENT", b"GOVERSION"))]


def _local_compiler(version):
    return [
        b"GO_TOOLCHAIN_ROOT=\"$(GOENV=off GOFLAGS='' GOWORK=off GOEXPERIMENT='' GOAMD64=v1 \\",
        b'    GOTOOLCHAIN=go' + version + b' GOPROXY=off go env GOROOT)" || {',
        b'[ "$(GOTOOLCHAIN=local "${GO_BIN}" version)" = "go version go' + version + b' linux/amd64" ] || {',
        b"""if ! GOTOOLCHAIN=local "${GO_BIN}" version -m "${NFPM_BIN}" | LC_ALL=C awk '""",
        b"export GOTOOLCHAIN=local", b"export GOENV=off", b"export GOEXPERIMENT=",
    ]


def _package_compiler(version):
    return [
        b"  GOENV: 'off'", b"  GOEXPERIMENT: ''", b"  GOTOOLCHAIN: 'local'",
        b'          [[ "$(go env GOVERSION)" == "go' + version + b'" ]]',
        b'          [[ "${GOENV}" == "off" ]]', b'          [[ "${GOTOOLCHAIN}" == "local" ]]',
        b'          [[ -z "${GOEXPERIMENT}" ]]',
    ] + [b"                GOENV=off \\", b"                GOEXPERIMENT= \\",
         b"                GOTOOLCHAIN=local \\"] * 3


def _toolchain(name, data, version):
    if name in MODULES:
        directives = [line.split() for line in data.splitlines()
                      if line.split()[:1] in ([b"go"], [b"toolchain"])]
        if directives != [[b"go", version]]:
            raise ValueError("unexpected module pin")
    elif name == BUILDER:
        if (_compiler_lines(data) != _local_compiler(version)
                or re.findall(rb"go version go(\S+) linux/amd64", data) != [version]):
            raise ValueError("unexpected local builder pin")
    elif name in WORKFLOWS:
        # Recognize the repository's exact three-line form. Count every
        # reference, including ones without a version input.
        lines = data.splitlines()
        setup = [i for i, line in enumerate(lines) if b"actions/setup-go" in line.lower()]
        pins = [i for i, line in enumerate(lines) if b"go-version" in line.lower()]
        if len(setup) != WORKFLOWS[name] or pins != [i + 2 for i in setup]:
            raise ValueError("unexpected workflow pins")
        for i in setup:
            if (not re.fullmatch(rb"        uses: actions/setup-go@[0-9a-f]{40}(?: # .*)?", lines[i])
                    or lines[i + 1] != b"        with:"
                    or lines[i + 2] != b"          go-version: '" + version + b"'"):
                raise ValueError("unexpected setup step")
        if name.endswith("/package.yml") and _compiler_lines(data) != _package_compiler(version):
            raise ValueError("unexpected builder version check")
    elif (Path(name).name in ("go.mod", "go.work")
          or (name.startswith(".github/workflows/")
              and (b"go-version" in data.lower() or b"actions/setup-go" in data.lower()))):
        raise ValueError("unreviewed toolchain input")


def _digest(items):
    return hashlib.sha256(json.dumps(items, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _commit(repository, oid):
    if (not re.fullmatch(r"[0-9a-f]{40}", oid)
            or _git(repository, "cat-file", "-t", oid) != b"commit\n"
            or int(_git(repository, "cat-file", "-s", oid)) > MAX_COMMIT):
        raise ValueError("expected a bounded commit")
    header = _git(repository, "cat-file", "commit", oid).partition(b"\n\n")[0]
    tree, *lines = header.splitlines()
    if not re.fullmatch(rb"tree [0-9a-f]{40}", tree):
        raise ValueError("missing commit tree")
    return tree[5:].decode(), [line[7:].decode() for line in lines if line.startswith(b"parent ")]


def review(repository: Path, base: str, candidate: str, go_version: str) -> dict:
    """Compare exact Git objects. An external reviewer must authenticate both pins."""
    if not re.fullmatch(r"1\.(?:26|27)\.(?:0|[1-9][0-9]?)", go_version):
        raise ValueError("invalid review pins")
    _commit(repository, base)
    _, parents = _commit(repository, candidate)
    if parents != [base]:
        raise ValueError("not a direct main-line successor")
    v5_acceptance.check_source_commit(repository, candidate)

    before = _inventory(repository, base)
    entries = _inventory(repository, candidate)
    if any(Path(name).name.lower() == "agents.md" for name in entries):
        raise ValueError("local instructions in candidate")
    if not (MODULES | WORKFLOWS.keys() | {BUILDER}) <= entries.keys():
        raise ValueError("missing toolchain input")
    content = {}
    retained = []
    for name, mode, data in _blobs(repository, entries):
        _toolchain(name, data, go_version.encode())
        entry = retirement.inventory_entry(name, data)
        if entry:
            retained.append(entry)
        content[name] = (mode, hashlib.sha256(data).hexdigest())

    # A rename is a removal and an addition. A mode-only change also matters.
    changed = {}
    for name in sorted(before.keys() | entries.keys()):
        old, new = before.get(name), entries.get(name)
        if old != new:
            changed[name] = (old, new)
    if not changed:
        raise ValueError("no change to review")
    counts = Counter("added" if old is None else "removed" if new is None else "modified"
                     for old, new in changed.values())
    return {
        "schema": "syswarden.source-review.v1", "purpose": "impact-review-only",
        "base": base, "candidate": candidate, "go_version": go_version,
        "files": len(entries), "content_sha256": _digest(content),
        "changes": dict(counts), "changes_sha256": _digest(changed),
        "retained_by_role": dict(Counter(entry["purpose"] for entry in retained)),
        "retained_sha256": _digest(retained),
        "toolchain_inputs_changed": bool(changed.keys() & (MODULES | WORKFLOWS.keys() | {BUILDER})),
    }


def compare_squash(repository, base, candidate, go_version, reviewed_head):
    """Match reviewed source to a squash merge, without transferring build evidence."""
    if reviewed_head in (base, candidate):
        raise ValueError("expected a distinct reviewed commit")
    reviewed_tree, _ = _commit(repository, reviewed_head)
    merged_tree, _ = _commit(repository, candidate)
    if merged_tree != reviewed_tree:
        raise ValueError("merge changed the reviewed tree")
    _commit(repository, base)
    # A same-tree descendant of the merge is not a pre-merge head.
    if _git(repository, "merge-base", "--all", candidate, reviewed_head) != base.encode() + b"\n":
        raise ValueError("unexpected review lineage")
    report = review(repository, base, candidate, go_version)
    return {
        "schema": "syswarden.squash-review.v1", "release_acceptance": False,
        "reviewed_head": reviewed_head, "tree": merged_tree, "merged": report,
    }


def _repin(name, data, old, new):
    """Produce the only allowed source edits for a compiler-only comparison."""
    _toolchain(name, data, old)
    if name in MODULES:
        return re.sub(rb"(?m)^go " + re.escape(old) + rb"$", b"go " + new, data)
    if name == BUILDER:
        for label in (b"GOTOOLCHAIN=go", b"go version go", b"Go "):
            data = data.replace(label + old, label + new)
        return data
    data = data.replace(b"go-version: '" + old + b"'", b"go-version: '" + new + b"'")
    return data.replace(b'go env GOVERSION)" == "go' + old + b'"',
                        b'go env GOVERSION)" == "go' + new + b'"')


def compare_return(repository, base, candidate, go_version, baseline_go_version, rollback):
    """Check a compiler-only trial and an exact source restoration on one line."""
    if baseline_go_version == go_version:
        raise ValueError("unchanged compiler")
    trial = review(repository, base, candidate, go_version)
    restored = review(repository, candidate, rollback, baseline_go_version)
    original, _ = _commit(repository, base)
    returned, _ = _commit(repository, rollback)
    if original != returned:
        raise ValueError("incomplete source restoration")

    files = MODULES | WORKFLOWS.keys() | {BUILDER}
    before, during = _inventory(repository, base), _inventory(repository, candidate)
    changed = {n for n in before.keys() | during.keys() if before.get(n) != during.get(n)}
    if changed != files:
        raise ValueError("expected a compiler-only transition")
    def declarations(entries):
        return {name: (mode, data) for name, mode, data in
                _blobs(repository, {n: entries[n] for n in sorted(files)})}

    expected = {
        name: (mode, _repin(name, data, baseline_go_version.encode(), go_version.encode()))
        for name, (mode, data) in declarations(before).items()
    }
    if declarations(during) != expected:
        raise ValueError("unexpected changes outside compiler pins")
    return {
        "schema": "syswarden.toolchain-return.v1", "release_acceptance": False,
        "restored_tree": returned, "trial": trial, "restored": restored,
    }


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid source review arguments.\n")


def _compiler_archives(stack, selection, trial):
    """Keep both approved toolchain downloads under observation during the trial review."""
    if __package__:
        from . import v5_origin_files
    else:
        import v5_origin_files
    directory, baseline, candidate = selection
    if baseline == candidate or any(not re.fullmatch("[0-9a-f]{64}", pin) or pin == "0" * 64
                                    for pin in (baseline, candidate)):
        raise ValueError("two independent compiler pins required")
    approved = {
        "go" + trial[stage]["go_version"] + ".linux-amd64.tar.gz": pin
        for stage, pin in (("restored", baseline), ("trial", candidate))
    }
    measured = stack.enter_context(v5_origin_files.observe_directory(Path(directory), set(approved)))
    if {name: pin for name, (_, pin) in measured.items()} != approved:
        raise ValueError("compiler download differs from the reviewed patch")
    return [dict(url="https://go.dev/dl/" + name, size=measured[name][0], sha256=pin)
            for name, pin in approved.items()]


def _size_budget(stack, selection, downloads, source, static_apk):
    """Check a separately pinned budget before inspecting either build export."""
    if __package__:
        from . import v5_migration_records as private, v5_migration_build as build
    else:
        import v5_migration_records as private
        import v5_migration_build as build
    root, pin = selection
    if not Path(root).is_absolute():
        raise ValueError("absolute size budget path required")
    directory, _ = stack.enter_context(private.files._private_root(Path(root)))
    records = private.Records(directory)
    raw = records.read("budget.json", 4096, private.delivery._require_pin(pin))
    records.recheck()
    stack.callback(records.recheck)
    plan = private.delivery.gate.decode_json(raw, "compiler size budget")
    expected = dict(schema="syswarden.compiler-size-budget.v1",
                    baseline=source["trial"]["base"], trial=source["trial"]["candidate"],
                    restored=source["restored"]["candidate"], compiler_sha256=[item["sha256"] for item in downloads],
                    executable_format="static-apk" if static_apk else "pie")
    approval = plan.pop("approved_unix_ms", None)
    limits = plan.pop("max_growth_bytes", None)
    if plan != expected or type(approval) is not int or approval <= 0:
        raise ValueError("unexpected compiler size budget scope")
    private.delivery.gate.exact_keys(limits, {"trial", "restored"}, "budget stages")
    for stage in limits.values():
        private.delivery.gate.exact_keys(stage, set(build.BINARIES), "executable limits")
        if any(type(value) is not int or not 0 <= value < private.files.MAX_BINARY_BYTES for value in stage.values()):
            raise ValueError("invalid executable growth limit")
    return approval, limits


def _size_growth(report, limits):
    sizes = {stage["role"]: stage["binaries"] for stage in report["stages"]}
    growth = {}
    for role, binaries in limits.items():
        growth[role] = {}
        for name, limit in binaries.items():
            difference = sizes[role][name]["size"] - sizes["baseline"][name]["size"]
            if difference > limit:
                raise ValueError("executable exceeds the approved growth limit")
            growth[role][name] = difference
    return growth


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for option in ("repository", "base", "candidate", "go-version"):
        parser.add_argument("--" + option, action="append", required=True)
    for option in ("reviewed-head", "baseline-go-version", "rollback", "builds", "builds-sha256",
                   "rebuilds", "rebuilds-sha256"):
        parser.add_argument("--" + option, action="append", default=[])
    parser.add_argument("--static-apk", action="append_const", const=True, default=[],
                        help="require two static Alpine exports instead of the default PIE pair")
    parser.add_argument("--compiler-archives", nargs=3, action="append", default=[],
                        metavar=("DIRECTORY", "BASELINE_SHA256", "TRIAL_SHA256"),
                        help="compare both compiler archives while reviewing a paired trial and return")
    parser.add_argument("--size-budget", nargs=2, action="append", default=[], metavar=("DIRECTORY", "SHA256"),
                        help="also check trial and restored binary sizes against predeclared growth limits")
    parser.add_argument("--runtime-comparison", nargs=3, action="append", default=[],
                        metavar=("DIRECTORY", "BUDGET_SHA256", "RESULTS_SHA256"),
                        help="also compare three rounds of runtime costs against a jointly approved budget")
    inputs = {k: v for k, v in vars(parser.parse_args(argv)).items() if v}
    try:
        if any(len(values) != 1 for values in inputs.values()):
            raise ValueError("ambiguous review inputs")
        args = {key: values[0] for key, values in inputs.items()}
        args["repository"] = Path(args["repository"])
        builds = args.pop("builds", None)
        digest = args.pop("builds_sha256", None)
        rebuilds = args.pop("rebuilds", None)
        second_digest = args.pop("rebuilds_sha256", None)
        static_apk = args.pop("static_apk", False)
        archives = args.pop("compiler_archives", None)
        budget = args.pop("size_budget", None)
        runtime = args.pop("runtime_comparison", None)
        if runtime is not None and budget is None:
            raise ValueError("runtime measurements require the pinned size budget")
        if budget is not None and archives is None:
            raise ValueError("a size budget requires both pinned compiler archives")
        if ((builds is None) != (digest is None) or builds == ""
                or (rebuilds is None) != (second_digest is None) or rebuilds == ""
                or rebuilds is not None and builds is None or static_apk and rebuilds is None):
            raise ValueError("incomplete build review")
        optional = args.keys() & {"reviewed_head", "baseline_go_version", "rollback"}
        if archives is not None and (optional != {"rollback", "baseline_go_version"} or rebuilds is None):
            raise ValueError("compiler archives require a paired trial and return")
        if not optional:
            result = review(**args)
        elif optional == {"reviewed_head"}:
            result = compare_squash(**args)
        elif optional == {"rollback", "baseline_go_version"}:
            result = compare_return(**args)
        else:
            raise ValueError("incomplete or conflicting review modes")
        if builds is not None:
            if __package__:
                from . import v5_build_review
            else:
                import v5_build_review
            with ExitStack() as stack:
                approved = deadline = None
                if archives is not None:
                    downloads = _compiler_archives(stack, archives, result)
                    if budget is not None:
                        approved, limits = _size_budget(stack, budget, downloads, result, static_apk)
                        if runtime is not None:
                            deadline = v5_build_review.runtime_comparison(
                                stack, runtime, budget[1], approved, (digest, second_digest))
                result = v5_build_review.compare(
                    args["repository"], result, Path(builds), digest,
                    static_apk=static_apk, build_after_ms=approved, build_before_ms=deadline,
                    rebuilds=Path(rebuilds) if rebuilds is not None else None, rebuilds_sha256=second_digest,
                )
                if archives is not None:
                    result.update(compiler_archives=downloads, compiler_provenance_verified=False)
                if budget is not None:
                    result.update(size_growth_bytes=_size_growth(result, limits), size_budget_sha256=budget[1],
                                  runtime_performance_verified=False)
                if runtime is not None:
                    result.update(runtime_samples_compared=9, runtime_rounds_compared=3)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Source review refused. Preserve the previous inventory.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
