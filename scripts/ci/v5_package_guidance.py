"""Review selected package guidance offline. Link targets and publication stay unverified."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from collections.abc import Callable

if __package__:
    from . import v5_acceptance, v5_source_review as sources
else:
    import v5_acceptance
    import v5_source_review as sources

CONTRACT = "scripts/ci/documentation_contract.json"
README = "README.md"
OPERATOR = "docs/technical/OPERATOR_VERSION_AND_DIAGNOSTICS.md"
NATIVE = "docs/v5/NATIVE_PACKAGE_IDENTITIES.md"
MAX_BYTES = 256 * 1024
REPOSITORY = "https://github.com/duggytuxy/syswarden"
INSTALL = "https://syswarden.io/docs/getting-started/"
VERSION = re.compile(r"v[1-9][0-9]{0,9}\.[0-9]{2}\.(?:0|[1-9][0-9]{0,9})")
URL = re.compile(r"""(?:https?://|(?<=\]\()|(?<=href=")|(?<=href='))[^\s`<>"'()]+""", re.IGNORECASE)
DOWNLOAD = re.compile(
    r"/(?:releases/(?:latest|download|tag/latest)|prod/linux/releases)(?:/|[?#]|$)"
    r"|\.(?:deb|rpm|apk)(?:[?#]|$)", re.IGNORECASE,
)


def check_downloads(text, expected):
    # Inventory literal download targets only. Release notes, source archives,
    # historical migration guides and the normal Releases index are separate.
    targets = [url for url in URL.findall(text) if DOWNLOAD.search(url)]
    if sorted(targets) != sorted(expected):
        raise ValueError("unexpected package or release download target")


def check_stable(text, stable):
    sbom = f"{REPOSITORY}/releases/download/{stable}/syswarden-sbom.spdx.json"
    check_downloads(text, [sbom])
    normalized = " ".join(text.split())
    expected = (
        f"The latest stable release is [{stable}]({REPOSITORY}/releases/tag/{stable})",
        f"[installation guide]({INSTALL})",
        f"The stable {stable} release publishes",
        f"[syswarden-sbom.spdx.json]({sbom})",
        f"| Verify and install {stable} | [Get started with the signed release]({INSTALL}) |",
    )
    records = re.findall(r"\[release verification record\]\(([^)\s]+)\)", text)
    record = (re.escape(REPOSITORY) + r"/blob/(?!0{40}/)[0-9a-f]{40}/docs/releases/"
              + re.escape(stable) + r"/README\.md")
    if (any(normalized.count(item) != 1 for item in expected)
            or len(records) != 1 or not re.fullmatch(record, records[0])):
        raise ValueError("stable release guidance differs from the tracked baseline")


def check_historical(text, baseline):
    check_downloads(text, [])
    heading = "## Authenticate a manual package download\n"
    section = text.partition(heading)[2].partition("\n## ")[0]
    version = baseline[1:]
    packages = [f"syswarden_{version}_amd64.deb", f"syswarden-{version}-1.x86_64.rpm",
                f"syswarden_{version}_x86_64.apk"]
    files = packages + ["SHA256SUMS.txt", "syswarden-update-manifest-v1.json",
                        "syswarden-update-manifest-v1.json.sig"]
    tutorial = "https://syswarden.io/docs/deployment-reference/"
    install = tutorial + "#4-verify-and-install-one-package"
    # Compare the copyable command as data. A tag and a filename list
    # alone cannot detect a substituted verifier or ignored exit status.
    command = "\n".join((
        "```sh",
        f"release_assets='/absolute/path/to/{baseline}-assets'",
        "GOFLAGS=-mod=readonly go run ./scripts/ci/update_manifest.go verify \\",
        '  --repository "$PWD" \\',
        f"  --tag {baseline} \\",
        '  --packages "$release_assets" \\',
        '  --manifest "$release_assets/syswarden-update-manifest-v1.json" \\',
        '  --signature "$release_assets/syswarden-update-manifest-v1.json.sig"',
        "```", "",
    ))
    before, matched, after = section.partition(command)
    if (text.count(heading) != 1 or set(VERSION.findall(section)) != {baseline}
            or not matched or not before.endswith("\n") or section.count("```") != 2 or "~~~" in section
            or not after.startswith("\nStop on any nonzero result. ")
            or "must run without sudo." not in before
            or "Do not run a newly downloaded CLI as the bootstrap verifier for itself." not in after
            or text.count(f"[deployment tutorial]({tutorial})") != 1
            or section.count(f"[{baseline} release]({REPOSITORY}/releases/tag/{baseline})") != 1
            or section.count(f"[installation procedure]({install})") != 1
            or re.findall(r"^- `([^`\n]+)`$", section, re.MULTILINE) != files
            or section.count(f"release_assets='/absolute/path/to/{baseline}-assets'") != 1
            or re.findall(r"--tag\s+(\S+)", section) != [baseline]):
        raise ValueError("historical manual package example differs from its baseline")
    return len(packages)


def check_planned(text):
    plan = v5_acceptance.package_paths("v5.00.0")["packages"]
    heading = "## Planned package paths"
    rows = [f'| {item["package"]} | {item["format"]} | `{item["url"].rsplit("/", 1)[1]}` |'
            for item in plan]
    v5_acceptance.check_table(text, heading, "| Identity | Format | Filename |", rows)
    prefix = plan[0]["url"].rsplit("/", 1)[0] + "/"
    discovery = "https://syswarden.io/prod/linux/releases/latest/"
    check_downloads(text, [discovery, prefix])
    section = text.partition(heading + "\n")[2].partition("\n## ")[0]
    if (section.count(f"`{prefix}`") != 1
            or section.count(f"proposed discovery endpoint is `{discovery}`") != 1
            or section.count("--package-paths v5.00.0\n") != 1):
        raise ValueError("planned package prefix or discovery guidance differs")
    return len(rows)


def review_guidance(read: Callable[[str], bytes]) -> dict:
    """Read each fixed input once. The caller selects the committed sources."""
    documents = []
    texts = {}
    for path in (CONTRACT, README, OPERATOR, NATIVE):
        try:
            raw = read(path)
            if not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_BYTES or b"\0" in raw:
                raise ValueError
            texts[path] = raw.decode("utf-8")
        except (OSError, LookupError, TypeError, ValueError):
            raise ValueError(f"unavailable or invalid guidance input {path}") from None
        documents.append({"path": path, "sha256": hashlib.sha256(raw).hexdigest()})

    try:
        contract = json.loads(texts[CONTRACT], object_pairs_hook=v5_acceptance.unique_object)
        stable = contract["stable_public_version"]
        baseline = contract["operational_wiki_baseline_version"]
        if not VERSION.fullmatch(stable) or not VERSION.fullmatch(baseline):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("invalid package guidance version contract") from None

    check_stable(texts[README], stable)
    return {
        "documents": documents,
        "planned_packages": check_planned(texts[NATIVE]),
        "historical_example_packages": check_historical(texts[OPERATOR], baseline),
        "outstanding": ["external_wiki", "external_site"],
    }


_PAGES = {".md", ".mdx", ".markdown", ".html", ".htm", ".adoc", ".rst", ".txt"}
_SUPPORT = {".yml", ".yaml", ".json", ".xml", ".js", ".toml", ".liquid", ".svg"}
_MARKERS = {
    "release": re.compile(r"/releases(?:[/#?]|\b)|/archive/refs/tags/", re.I),
    "moving": re.compile(r"/releases/(?:tag/)?latest\b", re.I),
    "package": re.compile(r"/prod/linux/|\.(?:deb|rpm|apk)\b", re.I),
    "verification": re.compile(r"sha256|manifest|sigstore|cosign|ed25519|provenance|sbom|signature", re.I),
    "command": re.compile(r"\b(?:curl|wget|apt(?:-get)?|dpkg|dnf|yum|rpm|apk|syswarden upgrade)\b", re.I),
    "visual": re.compile(r"!\[|<(?:img|svg|picture)\b|\bmermaid\b", re.I),
}
_MAX_MARKERS = 50_000
_MAX_LINES = 1_000_000


def external_inventory(repository: Path, commit: str, surface: str) -> dict:
    """Locate lines for private review without printing supplied paths or text."""
    if surface not in ("wiki", "site") or not repository.is_absolute():
        raise ValueError("expected an absolute documentation repository")
    tree, _ = sources._commit(repository, commit)
    entries = sources._inventory(repository, commit)
    if surface == "wiki" and not {"Home.md", "Deployment-Tutorial.md"} <= entries.keys():
        raise ValueError("wiki entry points missing")
    files = []
    pages = markers = lines = 0
    for index, (name, _, raw) in enumerate(sources._blobs(repository, entries), 1):
        suffix = Path(name).suffix.lower()
        kind = "page" if suffix in _PAGES else "support" if suffix in _SUPPORT else "opaque"
        row = dict(entry=index, blob=entries[name][1], sha256=hashlib.sha256(raw).hexdigest(), kind=kind)
        if kind != "opaque":
            lines += raw.count(b"\n") + 1
            if (lines > _MAX_LINES or b"\0" in raw
                    or raw.startswith(b"version https://git-lfs.github.com/spec/v1")):
                raise ValueError("documentation content unavailable")
            pages += int(kind == "page")
            matches = {}
            for number, line in enumerate(raw.decode("utf-8").split("\n"), 1):
                for category, pattern in _MARKERS.items():
                    if pattern.search(line):
                        markers += 1
                        if markers > _MAX_MARKERS:
                            raise ValueError("documentation markers exceed review limit")
                        matches.setdefault(category, []).append(number)
            row["lines"] = matches
        files.append(row)
    if pages == 0:
        raise ValueError("documentation pages missing")
    return dict(surface=surface, commit=commit, tree=tree, pages=pages, files=files, markers=markers)


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid documentation inventory arguments.\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for surface in ("wiki", "site"):
        parser.add_argument("--" + surface, action="append", nargs=2, metavar=("REPOSITORY", "COMMIT"))
    options = vars(parser.parse_args(argv))
    inventories = []
    try:
        for surface, selections in options.items():
            if selections is not None:
                (repository, commit), = selections
                inventories.append(external_inventory(Path(repository), commit, surface))
        if not inventories:
            raise ValueError("missing inventory")
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Documentation inventory failed. No report issued.", file=sys.stderr)
        return 1
    print(json.dumps(dict(schema="syswarden.external-guidance-inventory.v1", inventories=inventories,
                          manual_review_required=True, published_pages_verified=False,
                          release_acceptance=False), sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
