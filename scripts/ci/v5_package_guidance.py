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
from urllib.parse import urlsplit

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
_TARGET_VERSION = re.compile(
    r"/(?:releases/(?:tag|download)|prod/linux/releases|archive/refs/tags)/("
    + VERSION.pattern + r")(?=/|\.(?:tar\.gz|zip)$|$)"
)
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
_MAX_DISPOSITION_BYTES = 16 << 20


def _expanded_downloads(text):
    """Resolve a small copyable curl example using only constants declared in the block."""
    constants = {}
    used = set()
    targets = []
    length = 0

    def replace(match):
        name = match[1] or match[2]
        used.add(name)
        return constants[name]

    def expand(word):
        if len(word) > 4096 or word.count("$") > 32:
            raise ValueError("excessive download expression")
        if word.startswith('"') and word.endswith('"'):
            word = re.sub(r"\$\{([a-z][a-zA-Z0-9_]*)\}|\$([a-z][a-zA-Z0-9_]*)", replace, word[1:-1])
        elif word.startswith("'") and word.endswith("'"):
            word = word[1:-1]
        if not re.fullmatch(r"[a-zA-Z0-9._:/+-]{1,4096}", word):
            raise ValueError("unsupported download expression")
        return word

    for line in text.split("\n"):
        line = line.strip(" \t")
        if not line:
            continue
        assignment = re.fullmatch(r"([a-z][a-z0-9_]{0,62})=(.+)", line)
        if assignment:
            name, word = assignment.groups()
            if targets or name in constants or len(constants) >= 16:
                raise ValueError("ambiguous download constant")
            constants[name] = expand(word)
            continue
        command = re.fullmatch(r'curl -fsS -O ("[^"]+") \|\| exit 1', line)
        if not command:
            raise ValueError("unsupported download command")
        target = expand(command[1])
        length += len(target) + 1
        if (length > MAX_BYTES or not URL.fullmatch(target)
                or "/prod/linux/releases/" not in target or target.endswith("/")):
            raise ValueError("unexpected download target")
        targets.append(target)
    if not targets or used != constants.keys():
        raise ValueError("incomplete download example")
    return targets


def _package_targets(text):
    """Include origins assembled from local constants in both copy and promotion review."""
    lowered = text.lower()
    literal = "/prod/linux/" in lowered
    if not literal and "curl" not in lowered:
        return []
    try:
        return _expanded_downloads(text)
    except (KeyError, ValueError):
        if literal or (re.search(r"\bprod\b", lowered) and re.search(r"\blinux\b", lowered)):
            raise ValueError("ambiguous package download block") from None
        return []


def _package_urls_need_review(text):
    """Require the same immutable transfer set as the two-reader promotion rehearsal."""
    try:
        targets = _package_targets(text)
    except ValueError:
        return True
    if not targets:
        return False
    if __package__:
        from . import v5_origin_review as origin
    else:
        import v5_origin_review as origin

    if targets[0] == origin.BASE + "latest/channel.json":
        targets = targets[1:]
    if not targets:
        return False  # A standalone discovery example selects no package.
    version = None
    files = set()
    for target in targets:
        if not target.startswith(origin.BASE):
            return True
        release, separator, name = target[len(origin.BASE):].partition("/")
        if not separator or name in files or version is not None and release != version:
            return True
        files.add(name)
        version = release
    try:
        packages = origin.delivery.identity.identity_coordinates(version)
    except origin.delivery.identity.IdentityEvidenceError:
        return True
    return not any(files == {item.filename, *origin._verification_names(item.filename, item.family)}
                   for item in packages)


def _shell_blocks(raw, surface, entry, blocks):
    """Keep exact bytes between simple Markdown fences, including the final line feed."""
    fence = None
    body = 0
    opening = 0
    offset = 0
    for number, line in enumerate(raw.split(b"\n"), 1):
        next_line = offset + len(line) + 1
        line = line.removesuffix(b"\r")
        if fence is None:
            match = re.fullmatch(rb" {0,3}(`{3,}|~{3,})(.*)", line)
            if match:
                fence, info = match.groups()
                language = info.strip().split(None, 1)
                if language and language[0].lower() in (b"sh", b"bash", b"shell", b"zsh"):
                    opening, body = number, next_line
        else:
            closing = line.lstrip(b" ")
            if len(line) - len(closing) <= 3 and closing.startswith(fence) and not closing.rstrip(
                    b" \t").strip(fence[:1]):
                if opening:
                    data = raw[body:offset]
                    if not data.strip() or len(data) > MAX_BYTES or len(blocks) >= 4096:
                        raise ValueError("empty or excessive command example")
                    prompt = bool(re.search(rb"(?m)^[ \t]*[$#][ \t]+", data))
                    blocks.append(dict(surface=surface, entry=entry, line=opening,
                                       sha256=hashlib.sha256(data).hexdigest(), possible_prompt=prompt,
                                       package_urls_need_review=_package_urls_need_review(data.decode("utf-8"))))
                opening, fence = 0, None
        offset = next_line
    if fence is not None:
        raise ValueError("unfinished Markdown fence")


def external_inventory(repository: Path, commit: str, surface: str, *, commands=None, anchors=None) -> dict:
    """Locate lines for private review without printing supplied paths or text."""
    if surface not in ("wiki", "site") or not repository.is_absolute():
        raise ValueError("expected an absolute documentation repository")
    tree, _ = sources._commit(repository, commit)
    entries = sources._inventory(repository, commit)
    if surface == "wiki" and not {"Home.md", "Deployment-Tutorial.md"} <= entries.keys():
        raise ValueError("wiki entry points missing")
    files = []
    pages = markers = lines = targets = 0
    for index, (name, _, raw) in enumerate(sources._blobs(repository, entries), 1):
        suffix = Path(name).suffix.lower()
        kind = "page" if suffix in _PAGES else "support" if suffix in _SUPPORT else "opaque"
        row = dict(entry=index, blob=entries[name][1], sha256=hashlib.sha256(raw).hexdigest(), kind=kind)
        if raw.startswith(b"version https://git-lfs.github.com/spec/v1"):
            raise ValueError("documentation object unavailable")
        if kind != "opaque":
            lines += raw.count(b"\n") + 1
            if lines > _MAX_LINES or b"\0" in raw:
                raise ValueError("documentation content unavailable")
            pages += int(kind == "page")
            if commands is not None and suffix in (".md", ".mdx", ".markdown"):
                _shell_blocks(raw, surface, index, commands)
            matches = {}
            links = []
            for number, line in enumerate(raw.decode("utf-8").split("\n"), 1):
                for category, pattern in _MARKERS.items():
                    if pattern.search(line):
                        markers += 1
                        if markers > _MAX_MARKERS:
                            raise ValueError("documentation markers exceed review limit")
                        matches.setdefault(category, []).append(number)
                # Preserve separate positions for multiple literal targets on
                # one line, including repeated identical links in navigation.
                for match in URL.finditer(line):
                    target = match.group()
                    if DOWNLOAD.search(target) or _MARKERS["release"].search(target):
                        targets += 1
                        if targets > _MAX_MARKERS:
                            raise ValueError("documentation links exceed review limit")
                        link = dict(line=number, column=match.start() + 1,
                                    sha256=hashlib.sha256(target.encode()).hexdigest())
                        version = _TARGET_VERSION.search(re.split(r"[?#]", target, maxsplit=1)[0])
                        if version:
                            link["version_sha256"] = hashlib.sha256(version[1].encode()).hexdigest()
                        links.append(link)
                        # Do not silently classify URLs in shell commands or prose as anchors.
                        if anchors is not None and line[max(0, match.start() - 6):match.start()].lower().endswith(
                                ("](", 'href="', "href='")):
                            anchors.append(dict(surface=surface, entry=index, line=number,
                                                column=link["column"], sha256=link["sha256"]))
            row["lines"] = matches
            row["targets"] = links
        files.append(row)
    if pages == 0:
        raise ValueError("documentation pages missing")
    return dict(surface=surface, commit=commit, tree=tree, pages=pages, files=files, markers=markers, targets=targets)


def _positions(inventories):
    for inventory in inventories:
        for row in inventory["files"]:
            surface, entry = inventory["surface"], row["entry"]
            yield (surface, entry, None, None), None
            by_line = {number: [] for lines in row.get("lines", {}).values() for number in lines}
            for target in row.get("targets", []):
                by_line.setdefault(target["line"], []).append(target)
            for line, targets in sorted(by_line.items()):
                yield (surface, entry, line, None), None
                for target in targets:
                    yield (surface, entry, line, target["column"]), target.get("version_sha256")


def _compare_copies(records, pin, commands, inventory_pin, decisions_pin):
    """Match private copy-control exports to every identified block. Never execute the contents."""
    wire = records.read("copies.json", _MAX_DISPOSITION_BYTES, pin)
    document = json.loads(wire.decode("utf-8"), object_pairs_hook=v5_acceptance.unique_object)
    if type(document) is not dict:
        raise ValueError("invalid rendered command inventory")
    copies = document.pop("copies", None)
    if (document != dict(schema="syswarden.guidance-copies.v1", inventory_sha256=inventory_pin,
                         dispositions_sha256=decisions_pin) or type(copies) is not list or not commands):
        raise ValueError("incorrect rendered command scope")
    for expected, row in zip(commands, copies, strict=True):
        if (type(row) is not dict or set(row) != {"surface", "entry", "line", "text"}
                or type(row["entry"]) is not int or type(row["line"]) is not int
                or type(row["text"]) is not str or expected["possible_prompt"]
                or expected["package_urls_need_review"]):
            raise ValueError("invalid copy, possible shell prompt or ambiguous package URLs")
        if (any(row[key] != expected[key] for key in ("surface", "entry", "line"))
                or hashlib.sha256(row["text"].encode("utf-8")).hexdigest() != expected["sha256"]):
            raise ValueError("rendered command differs from its source")
    return copies


def _compare_transfers(selection, copies, matrix_version=None):
    """Compare exact rendered download blocks against one discovery and the audited GET sequences."""
    if __package__:
        from . import v5_origin_review as origin
    else:
        import v5_origin_review as origin
    channel, *requests = selection
    approved = {origin.delivery._require_pin(pin) for pin in requests}
    if not approved or len(approved) != len(requests):
        raise ValueError("missing or duplicate promotion transfer")
    observed = set()
    versions = set()
    expected = None
    if matrix_version is not None:
        expected = {item["url"] for item in v5_acceptance.package_paths(matrix_version)["packages"]}
    selections = set()
    count = 0
    for row in copies:
        targets = _package_targets(row["text"])
        if not targets:
            continue
        # _compare_copies has already rejected incomplete verification
        # sets, ambiguous assignments and malformed package selections.
        if len(targets) < 2 or targets[0] != origin.BASE + "latest/channel.json":
            raise ValueError("expected discovery and immutable downloads together")
        versions.add(targets[1].removeprefix(origin.BASE).partition("/")[0])
        if expected is not None:
            packages_in_block = expected.intersection(targets)
            if len(packages_in_block) != 1:
                raise ValueError("expected one package from the reviewed release")
            selections.update(packages_in_block)
        observed.add(origin.request_sequence_sha256(channel, targets))
        count += 1
    if len(versions) != 1 or observed != approved:
        raise ValueError("rendered downloads differ from the promotion rehearsal")
    if expected is not None and selections != expected:
        raise ValueError("incomplete package transfer matrix")
    return count


def _compare_links(records, pin, anchors, inventory_pin, decisions_pin):
    """Compare literal attributes and the browser's resolved destination without following links."""
    wire = records.read("links.json", _MAX_DISPOSITION_BYTES, pin)
    document = json.loads(wire.decode("utf-8"), object_pairs_hook=v5_acceptance.unique_object)
    if type(document) is not dict:
        raise ValueError("invalid rendered link inventory")
    links = document.pop("links", None)
    if (document != dict(schema="syswarden.guidance-links.v1", inventory_sha256=inventory_pin,
                         dispositions_sha256=decisions_pin) or type(links) is not list or not anchors):
        raise ValueError("incorrect rendered link scope")
    position = ("surface", "entry", "line", "column")
    for expected, row in zip(anchors, links, strict=True):
        if (type(row) is not dict or set(row) != {*position, "attribute", "destination"}
                or any(type(row[key]) is not type(expected[key]) or row[key] != expected[key] for key in position)):
            raise ValueError("misplaced rendered link")
        value = row["attribute"]
        if (type(value) is not str or len(value) > 4096 or not value.isascii() or not value.isprintable()
                or "\\" in value or hashlib.sha256(value.encode("ascii")).hexdigest() != expected["sha256"]):
            raise ValueError("rendered link differs from source")
        if value.startswith("/") and not value.startswith("//"):
            origin = "https://syswarden.io" if expected["surface"] == "site" else "https://github.com"
            value = origin + value
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or url.username is not None or url.port is not None
                or (url.path.startswith("/prod/linux/") and url.netloc != "syswarden.io")
                or row["destination"] != value):
            raise ValueError("unexpected rendered destination")
    return links


def _compare_package_links(links, decisions, copies, version):
    """Reconcile active download links with the already verified promotion examples."""
    if __package__:
        from . import v5_origin_review as origin
    else:
        import v5_origin_review as origin
    expected = {item["url"] for item in v5_acceptance.package_paths(version)["packages"]}
    approved = {url for block in copies for url in _package_targets(block["text"])}
    approved.update((origin.BASE + "latest/", origin.BASE + version + "/"))

    def position(row):
        return row["surface"], row["entry"], row["line"], row["column"]

    def components(tag):
        return tuple(map(int, tag[1:].split(".")))

    dispositions = {position(row): row for row in decisions if row["column"] is not None}
    found = set()
    for row in links:
        target = row["destination"]
        if not DOWNLOAD.search(target):
            continue
        decision = dispositions[position(row)]
        if decision["action"] == "historical":
            # Only an explicitly older, literal version can leave active coverage.
            tag = _TARGET_VERSION.search(re.split(r"[?#]", target, maxsplit=1)[0])
            if not tag or tag[1] != decision["version"] or components(tag[1]) >= components(version):
                raise ValueError("historical link lacks an older pinned release")
            if tag[1].startswith("v5."):
                base = origin.BASE + tag[1] + "/"
                names = origin._object_names(tag[1]) | {""}
            else:
                base = REPOSITORY + "/releases/download/" + tag[1] + "/"
                names = origin.release_gate.expected_release_assets(tag[1])
            if not target.startswith(base) or target[len(base):] not in names:
                raise ValueError("historical download differs from its release inventory")
            continue
        if decision["action"] != "retain" or target not in approved:
            raise ValueError("active download differs from the reviewed promotion")
        if target in expected:
            found.add(target)
    if found != expected:
        raise ValueError("incomplete rendered package links")


def _dispositions(selection, inventories, inventory_pin, commands, copies_pin, anchors=None, links_pin=None,
                  promotion=None, matrix_version=None, link_matrix=False):
    """Compare complete reviewer coverage without disclosing any private text."""
    if __package__:
        from . import v5_migration_records as private
    else:
        import v5_migration_records as private
    directory, pin = selection
    if not Path(directory).is_absolute() or [item["surface"] for item in inventories] != ["wiki", "site"]:
        raise ValueError("both external inventories and an absolute review path required")
    with private.files._private_root(Path(directory)) as (root, _):
        records = private.Records(root)
        wire = records.read("dispositions.json", _MAX_DISPOSITION_BYTES, pin)
        document = json.loads(wire.decode("utf-8"), object_pairs_hook=v5_acceptance.unique_object)
        if (type(document) is not dict or set(document) != {"schema", "inventory_sha256", "decisions"}
                or document["schema"] != "syswarden.external-guidance-dispositions.v1"
                or document["inventory_sha256"] != inventory_pin or type(document["decisions"]) is not list):
            raise ValueError("incorrect disposition scope")
        counts = dict(retain=0, historical=0, correct=0)
        fields = {"surface", "entry", "line", "column", "action", "version", "reason"}
        for (position, tag_pin), row in zip(_positions(inventories), document["decisions"], strict=True):
            if type(row) is not dict or set(row) != fields:
                raise ValueError("invalid disposition fields")
            for field, value in zip(("surface", "entry", "line", "column"), position, strict=True):
                if type(row[field]) is not type(value) or row[field] != value:
                    raise ValueError("missing or misplaced disposition")
            action, version, reason = row["action"], row["version"], row["reason"]
            if (type(action) is not str or action not in counts or type(reason) is not str
                    or not reason.strip() or len(reason) > 500 or not reason.isprintable()
                    or (action == "historical" and (type(version) is not str or not VERSION.fullmatch(version)))
                    or (action != "historical" and version is not None)):
                raise ValueError("invalid disposition")
            if action == "historical" and tag_pin and hashlib.sha256(version.encode()).hexdigest() != tag_pin:
                raise ValueError("historical version differs from the literal release target")
            counts[action] += 1
        transfers = None
        if copies_pin is not None:
            copies = _compare_copies(records, copies_pin, commands, inventory_pin, pin)
            if promotion is not None:
                transfers = _compare_transfers(promotion, copies, matrix_version)
        if links_pin is not None:
            links = _compare_links(records, links_pin, anchors, inventory_pin, pin)
            if link_matrix:
                _compare_package_links(links, document["decisions"], copies, matrix_version)
        records.claim_files(set())
        records.recheck()
    return counts, transfers


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid documentation inventory arguments.\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    for surface in ("wiki", "site"):
        parser.add_argument("--" + surface, action="append", nargs=2, metavar=("REPOSITORY", "COMMIT"))
    parser.add_argument("--dispositions", action="append", nargs=2, metavar=("DIRECTORY", "SHA256"),
                        help="compare a pinned decision for every file, marked line and literal target")
    parser.add_argument("--command-inventory", action="count", default=0,
                        help="include positions and digests for Markdown shell examples")
    parser.add_argument("--rendered-commands", action="append", metavar="SHA256",
                        help="compare private copies from rendered pages with the pinned shell examples")
    parser.add_argument("--promotion-transfers", action="append", nargs="+", metavar="SHA256",
                        help="compare rendered downloads against a channel pin and its ordered GET sequence pins")
    parser.add_argument("--complete-transfer-matrix", action="append", metavar="VERSION",
                        help="require both package identities in every family for the independently selected version")
    parser.add_argument("--rendered-links", action="append", metavar="SHA256",
                        help="compare private rendered release links and resolved destinations")
    parser.add_argument("--complete-link-matrix", action="count", default=0,
                        help="require rendered package links matching all six promoted selections")
    options = vars(parser.parse_args(argv))
    dispositions = options.pop("dispositions")
    inventory = options.pop("command_inventory")
    copies = options.pop("rendered_commands")
    promotions = options.pop("promotion_transfers")
    matrix = options.pop("complete_transfer_matrix")
    links = options.pop("rendered_links")
    link_matrix = options.pop("complete_link_matrix")
    anchors = [] if links else None
    commands = [] if inventory or copies else None
    inventories = []
    try:
        if link_matrix and (link_matrix != 1 or links is None or matrix is None):
            raise ValueError("link coverage requires rendered links and a complete transfer matrix")
        if matrix is not None and (len(matrix) != 1 or promotions is None):
            raise ValueError("a transfer matrix requires one version and the promotion requests")
        if promotions is not None and (len(promotions) != 1 or copies is None):
            raise ValueError("promotion transfers require rendered commands")
        if inventory > 1 or any(option is not None and (len(option) != 1 or dispositions is None)
                                for option in (copies, links)):
            raise ValueError("ambiguous or incomplete command selections")
        for surface, selections in options.items():
            if selections is not None:
                (repository, commit), = selections
                inventories.append(external_inventory(Path(repository), commit, surface,
                                                      commands=commands, anchors=anchors))
        if not inventories:
            raise ValueError("missing inventory")
        pin = sources._digest(inventories)
        report = dict(schema="syswarden.external-guidance-inventory.v1", inventories=inventories,
                      inventory_sha256=pin, manual_review_required=True, published_pages_verified=False,
                      release_acceptance=False)
        if dispositions is not None:
            selection, = dispositions
            counts, transfers = _dispositions(selection, inventories, pin, commands, copies[0] if copies else None,
                                              anchors, links[0] if links else None,
                                              promotions[0] if promotions else None, matrix[0] if matrix else None,
                                              link_matrix=bool(link_matrix))
            report.update(dispositions=counts, commands_verified=False)
            if transfers is not None:
                report.update(rendered_transfers_compared=transfers)
                if matrix:
                    report.update(complete_transfer_matrix=matrix[0])
            if links:
                report.update(rendered_links_compared=len(anchors), remote_targets_verified=False)
                if link_matrix:
                    report.update(complete_link_matrix=matrix[0])
        if commands is not None:
            report.update(command_blocks=commands, commands_verified=False)
            if copies:
                report["rendered_copies_compared"] = len(commands)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("Documentation inventory failed. No report issued.", file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
