"""Compare a private v5 delivery snapshot with an independently authorized review.

Use a trusted checkout of this tool on Linux AMD64. No package is extracted or
executed. The existing Go updater verifier authenticates the proposed inventory.
Native signatures and extraction remain separate, earlier evidence obligations.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

if __package__:
    from . import native_package_identity_evidence as identity
    from . import native_package_signature_gate as gate
    from . import v5_acceptance, v5_package_guidance, v5_package_payload, v5_package_records
else:
    import native_package_identity_evidence as identity
    import native_package_signature_gate as gate
    import v5_acceptance
    import v5_package_guidance
    import v5_package_payload
    import v5_package_records


ROOTS = "src/core/syswarden-cli/pkg/system/release_trust_roots.json"
MANIFEST = "syswarden-update-manifest-v1.json"
SIGNATURE = MANIFEST + ".sig"
CHECKSUMS = "SHA256SUMS.txt"
SCHEMA = "syswarden-package-delivery-review/v1"
PIN = re.compile(r"(?!0{64}$)[0-9a-f]{64}")
CHOICES = ("fresh", *identity.PACKAGE_IDENTITIES)


def _require_pin(value):
    if not isinstance(value, str) or not PIN.fullmatch(value):
        raise ValueError("invalid review digest")
    return value


def _match(data, pin):
    if hashlib.sha256(data).hexdigest() != _require_pin(pin):
        raise ValueError("review digest mismatch")


def _committed(repository: Path, commit: str, path: str) -> bytes:
    """Read only fixed regular blobs, independent of the current worktree."""
    def git(*args):
        return subprocess.check_output(
            ["git", "--no-replace-objects", "-c", "core.fsmonitor=false", *args],
            cwd=repository, stderr=subprocess.DEVNULL, timeout=30,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "GIT_NO_LAZY_FETCH": "1",
                 "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"},
        )

    entry = git("ls-tree", "-z", "--full-tree", commit, "--", path)
    match = re.fullmatch(rb"100644 blob ([0-9a-f]{40})\t" + re.escape(path.encode()) + rb"\0", entry)
    if not match:
        raise ValueError("required regular source blob missing")
    blob = match[1].decode("ascii")
    size = int(git("cat-file", "-s", blob))
    if not 0 < size <= v5_package_guidance.MAX_BYTES:
        raise ValueError("source document exceeds its bound")
    data = git("cat-file", "blob", blob)
    if size != len(data):
        raise ValueError("source document size changed")
    return data


def _check_sources(repository, commit, release, trust_pin):
    v5_acceptance.check_source_commit(repository, commit)

    def read(path):
        return _committed(repository, commit, path)

    roots = read(ROOTS)
    _match(roots, trust_pin)
    updater = read("src/core/syswarden-cli/pkg/system/upgrade.go")
    if re.findall(rb'^var Version = "(v[0-9.]+)"$', updater, re.M) != [release.encode("ascii")]:
        raise ValueError("updater version differs from the requested candidate")
    versions = re.findall(rb"^Current source version: \*\*(v[0-9.]+)\*\*\.$", read("README.md"), re.M)
    if versions != [release.encode("ascii")]:
        raise ValueError("source version differs from the requested candidate")
    return roots, v5_package_guidance.review_guidance(read)


def _check_updater(assets, roots, release):
    # Execute only the trusted review tool's verifier. Never run source from
    # the candidate repository or inherit signing material and Go overrides.
    verifier = Path(__file__).resolve().with_name("update_manifest.go")
    env = {key: os.environ[key] for key in ("HOME", "PATH", "GOCACHE", "TMPDIR") if key in os.environ}
    env.update(GOWORK="off", GOENV="off", GOPROXY="off", GOTOOLCHAIN="local",
               GOTELEMETRY="off", GOMAXPROCS="2", CGO_ENABLED="0", GOFLAGS="-mod=readonly -p=1")
    with tempfile.TemporaryDirectory(prefix="v5-review-") as work:
        root = Path(work).resolve()
        target = root / ROOTS
        target.parent.mkdir(parents=True)
        target.write_bytes(roots)
        subprocess.run(
            ["go", "run", str(verifier), "verify", "--repository", str(root), "--tag", release,
             "--packages", str(assets), "--manifest", str(assets / MANIFEST),
             "--signature", str(assets / SIGNATURE)],
            cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, check=True, timeout=180,
        )


def _check_assets(files, assets, records, native, manifest_pin):
    names = {r["filename"] for r in records}
    signatures = [x["file"] for x in native["deb_signatures"]]
    files.directory(assets, names | {s["name"] for s in signatures} | {MANIFEST, SIGNATURE, CHECKSUMS}, set())
    for item in signatures:
        if files.record(assets / item["name"], gate.MAX_DEB_SIGNATURE_BYTES) != item:
            raise ValueError("detached signature differs from the reviewed package")
    for item in records:
        observed = files.record(assets / item["filename"], gate.MAX_PACKAGE_BYTES)
        if observed["size"] != item["size"] or observed["sha256"] != item["sha256"]:
            raise ValueError("delivery package differs from the reviewed artifact")
    checksums = "".join(f'{r["sha256"]}  {r["filename"]}\n' for r in records)
    if files.read(assets / CHECKSUMS, 65536) != checksums.encode("ascii"):
        raise ValueError("delivery checksums differ from the ordered inventory")
    _match(files.read(assets / MANIFEST, 65536), manifest_pin)
    return files.record(assets / SIGNATURE, 256)["sha256"]


def _check_payloads(files, directory, plan, records, catalog_sha256):
    names = {record["filename"] for record in records}
    files.directory(directory, set(), names)
    pins = gate.exact_keys(plan["payloads"], names, "reviewed payloads")
    summaries = []
    for item in records:
        name = item["filename"]
        expected = gate.exact_keys(pins[name], {"archive_sha256", "tree_sha256", "executables"}, "payload binding")
        if _require_pin(expected["archive_sha256"]) != item["sha256"]:
            raise ValueError("payload was reviewed for another package")
        observed = v5_package_payload.review_payload(
            directory / name, expected["executables"], catalog_sha256=catalog_sha256,
        )
        if not observed["control_files"] or observed["tree_sha256"] != _require_pin(expected["tree_sha256"]):
            raise ValueError("missing package controls or changed payload")
        summaries.append(observed)
    return summaries


def review(repository: Path, directory: Path, *, release: str, commit: str,
           plan_sha256: str, family: str, installation: str, compare_archives: bool = False) -> dict:
    """Read an immutable private snapshot under the caller's exclusive custody."""
    result, _, _ = _review(repository, directory, release=release, commit=commit,
                           plan_sha256=plan_sha256, family=family, installation=installation,
                           compare_archives=compare_archives)
    return result


def _review(repository: Path, directory: Path, *, release: str, commit: str,
            plan_sha256: str, family: str, installation: str,
            catalog_sha256: str | None = None, compare_archives: bool = False,
            rechecks=None, build_exports=None, build_before_ms=None) -> tuple[dict, dict, str]:
    """Keep the original report, asset pins and exact qualification pin bound to the same observation."""
    if build_before_ms is not None and build_exports is None:
        raise ValueError("build deadline requires paired exports")
    if type(compare_archives) is not bool or build_exports is not None and (
            not compare_archives or rechecks is None or type(build_exports) is not tuple or len(build_exports) != 3):
        raise ValueError("invalid archive review option")
    if family not in identity.FAMILIES or installation not in CHOICES:
        raise ValueError("unknown platform or installation identity")
    paths = v5_acceptance.package_paths(release)["packages"]
    directory = directory.absolute()
    files = identity._ObservedFiles()
    files.directory(directory, {"review.json", "headers.json"}, {"assets", "payloads"})
    if directory.stat().st_mode & 0o7777 != 0o700:
        raise ValueError("review snapshot must be private")
    raw = files.read(directory / "review.json", gate.MAX_JSON_BYTES)
    _match(raw, plan_sha256)
    plan = gate.exact_keys(gate.decode_json(raw, "delivery review"), {
        "schema", "release", "commit", "headers_sha256", "trust_sha256",
        "manifest_sha256", "payloads",
    }, "delivery review")
    if plan["schema"] != SCHEMA or plan["release"] != release or plan["commit"] != commit:
        raise ValueError("wrong delivery review scope")
    summary = files.read(directory / "headers.json", gate.MAX_JSON_BYTES)
    records = v5_package_records.review_records(summary, plan["headers_sha256"], release, commit)
    headers = gate.decode_json(summary, "reviewed headers")
    native = headers["native_signatures"]
    roots, guidance = _check_sources(repository, commit, release, plan["trust_sha256"])
    assets = directory / "assets"
    signature = _check_assets(files, assets, records, native, plan["manifest_sha256"])
    _check_updater(assets, roots, release)
    trees = _check_payloads(files, directory / "payloads", plan, records, catalog_sha256)
    packages = [{**path, **record, "payload": tree}
                for path, record, tree in zip(paths, records, trees, strict=True)]
    schema = "syswarden-package-delivery-result/v1"
    extra = {}
    if compare_archives:
        if __package__:
            from . import v5_archive_review
        else:
            import v5_archive_review
        v5_archive_review.compare(files, assets, packages, native, release)
        schema = v5_archive_review.SCHEMA
        if build_exports is not None:
            if __package__:
                from . import v5_build_review
            else:
                import v5_build_review
            extra["rebuilds"] = v5_build_review.compare_origin(
                repository, headers, plan["payloads"], *build_exports, rechecks=rechecks,
                build_before_ms=build_before_ms,
            )

    def recheck():
        # Exports are outside the asset observer. Check their approved
        # contents again after decoding all six containers.
        if compare_archives and trees != _check_payloads(files, directory / "payloads", plan, records, catalog_sha256):
            raise ValueError("reviewed package exports changed")
        files.recheck()

    recheck()
    if rechecks is not None:
        # A multi-version review repeats these checks after the last version.
        # Retain hashes and metadata only, never archive or payload bytes.
        rechecks.append(recheck)
    wanted = "syswarden-base" if installation == "fresh" else installation
    selected, = (p for p in packages if p["format"] == family and p["package"] == wanted)
    inventory = {path.name: (record["size"], record["sha256"])
                 for path, (_, _, record) in files.files.items() if path.parent == assets}
    return {
        **extra, "schema": schema, "release": release, "commit": commit,
        "review_sha256": plan_sha256, "manifest_sha256": plan["manifest_sha256"],
        "signature_sha256": signature, "installation": installation, "selected": selected["filename"],
        "packages": packages, "guidance": guidance, "updater_signature_verified": True,
        "native_signatures_rechecked": False, "preview_only": True, "publishing": False,
        "native_installation_acceptance": False, "release_acceptance": False,
    }, inventory, plan["headers_sha256"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--compare-archives", action="store_true",
                        help="also compare every package member with the reviewed export")
    parser.add_argument("--repository", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--family", choices=identity.FAMILIES, required=True)
    parser.add_argument("--installation", choices=CHOICES, required=True)
    try:
        result = review(**vars(parser.parse_args()))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Package review failed. No delivery inventory was authorized.", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
