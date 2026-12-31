"""Repository and synthetic checks for the selected offline guidance inventory."""

import contextlib
import hashlib
import io
import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

if __package__:
    from . import v5_package_guidance as guidance
    from . import v5_source_review_test as sources
else:
    import v5_package_guidance as guidance
    import v5_source_review_test as sources


class PackageGuidanceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[2]
        cls.inputs = {name: (root / name).read_bytes() for name in (
            guidance.CONTRACT, guidance.README, guidance.OPERATOR, guidance.NATIVE,
        )}

    def review(self, path, raw):
        return guidance.review_guidance((self.inputs | {path: raw}).__getitem__)

    def reject_change(self, path, old, new):
        original = self.inputs[path]
        self.assertIn(old, original)
        with self.assertRaises(ValueError):
            self.review(path, original.replace(old, new, 1))

    def test_repository_review_is_bounded_and_reports_only_metadata(self):
        calls = []

        def read(name):
            calls.append(name)
            return self.inputs[name]

        report = guidance.review_guidance(read)
        self.assertEqual(calls, list(self.inputs))
        self.assertEqual(report, {
            "documents": [{"path": name, "sha256": hashlib.sha256(raw).hexdigest()}
                          for name, raw in self.inputs.items()],
            "planned_packages": 6,
            "historical_example_packages": 3,
            "outstanding": ["external_wiki", "external_site"],
        })

    def test_stable_and_historical_versions_are_independent(self):
        for key in (b"stable_public_version", b"operational_wiki_baseline_version"):
            with self.subTest(key=key):
                self.reject_change(guidance.CONTRACT, key, b"missing")
                self.reject_change(guidance.CONTRACT, b"{", b'{"' + key + b'":"v4.00.0",')
        contract = json.loads(self.inputs[guidance.CONTRACT])
        stable = contract["stable_public_version"].encode()
        historical = contract["operational_wiki_baseline_version"].encode()
        record = re.search(rb"/blob/[0-9a-f]{40}/docs/releases/", self.inputs[guidance.README])
        self.assertIsNotNone(record)
        for old, new in (
            (b"/releases/tag/" + stable, b"/releases/tag/" + historical),
            (b"/releases/download/" + stable + b"/", b"/releases/download/" + historical + b"/"),
            (b"/docs/releases/" + stable + b"/", b"/docs/releases/" + historical + b"/"),
            (record[0], b"/blob/main/docs/releases/"),
            (b"Verify and install " + stable, b"Verify and install " + historical),
            (b"installation guide](https://syswarden.io/", b"installation guide](https://example.invalid/"),
        ):
            with self.subTest(field=old):
                self.reject_change(guidance.README, old, new)
        for old, new in (
            (b"/releases/tag/" + historical, b"/releases/tag/" + stable),
            (b"--tag " + historical, b"--tag " + stable),
            (b"syswarden_" + historical[1:] + b"_amd64.deb", b"syswarden_" + stable[1:] + b"_amd64.deb"),
            (b"syswarden-update-manifest-v1.json.sig", b"other.sig"),
            (b"#4-verify-and-install-one-package", b"#other"),
        ):
            with self.subTest(field=old):
                self.reject_change(guidance.OPERATOR, old, new)

    def test_manual_verification_rejects_bypassed_or_replaced_commands(self):
        for old, new in (
            (b"GOFLAGS=-mod=readonly", b"sudo GOFLAGS=-mod=readonly"),
            (b"go run ./scripts/ci/update_manifest.go verify", b"./syswarden-cli verify"),
            (b'--repository "$PWD"', b'--repository "$release_assets"'),
            (b'--packages "$release_assets"', b'--packages "$PWD"'),
            (b'--manifest "$release_assets/', b'--manifest "$PWD/'),
            (b'--signature "$release_assets/', b'--ignored "$release_assets/'),
            (b'.json.sig"\n```', b'.json.sig" || true\n```'),
            (b"Stop on any nonzero result.", b"Continue after an error."),
            (b"must run without sudo.", b"may run as root."),
            (b"Do not run a newly downloaded CLI", b"Run a newly downloaded CLI"),
        ):
            with self.subTest(field=old):
                self.reject_change(guidance.OPERATOR, old, new)

    def test_planned_prefix_and_all_standard_package_names(self):
        for old, new in (
            (b"--package-paths v5.00.0", b"--package-paths latest"),
            (b"/releases/v5.00.0/", b"/releases/v5.00.1/"),
            (b"/releases/latest/", b"/releases/latest/SHA256SUMS.txt"),
            (b"proposed discovery endpoint", b"installation endpoint"),
            (b"## Planned package paths", b"## Planned package paths\n## Planned package paths"),
        ):
            with self.subTest(field=old):
                self.reject_change(guidance.NATIVE, old, new)
        for entry in guidance.v5_acceptance.package_paths("v5.00.0")["packages"]:
            filename = entry["url"].rsplit("/", 1)[1].encode()
            with self.subTest(package=filename):
                self.reject_change(guidance.NATIVE, filename, b"unexpected")

    def test_rejects_moving_downloads_without_echoing_targets(self):
        for path in (guidance.README, guidance.OPERATOR, guidance.NATIVE):
            for target in (
                "https://github.com/duggytuxy/syswarden/releases/latest",
                "https://syswarden.io/prod/linux/releases/latest/SHA256SUMS.txt",
                "https://example.invalid/current/package.rpm?download",
                "../releases/latest/download/manifest.json",
            ):
                with self.subTest(path=path, target=target):
                    raw = self.inputs[path] + f"\n[Download]({target})\n".encode()
                    with self.assertRaises(ValueError) as caught:
                        self.review(path, raw)
                    self.assertNotIn(target, str(caught.exception))

    def test_keeps_source_archives_and_historical_notes(self):
        extra = (b"\n[Source](https://github.com/duggytuxy/syswarden/archive/refs/tags/v4.03.2.tar.gz)"
                 b"\n[Historical notes](https://github.com/duggytuxy/syswarden/releases/tag/v4.03.2)\n")
        self.review(guidance.README, self.inputs[guidance.README] + extra)

    def test_rejects_missing_invalid_or_large_inputs(self):
        for invalid in (None, b"", b"\xff", b"\0", b"x" * (guidance.MAX_BYTES + 1)):
            with self.assertRaises(ValueError):
                self.review(guidance.README, invalid)
        with self.assertRaises(ValueError):
            guidance.review_guidance({}.__getitem__)


class ExternalGuidanceTests(unittest.TestCase):
    git = sources.SourceFixture.git
    write = sources.SourceFixture.write
    commit = sources.SourceFixture.commit

    def setUp(self):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        self.repo = Path(private.name)
        self.git("init", "--quiet", "--object-format=sha1")
        self.write("Home.md", b"[Deployment](Deployment-Tutorial.md)\n")
        self.write("Deployment-Tutorial.md", b"curl https://example.invalid/releases/latest/private-name.deb\n"
                                             b"sha256sum private-name.deb\n")
        self.write("_Sidebar.md", b"![example](screenshot.png)\n")
        self.write("screenshot.png", b"\x00opaque")
        self.wiki = self.commit()
        self.write("blog/private-name.html", b"<img src='screenshot.png'>\n"
                                             b"<a href='/prod/linux/releases/v5.00.0/'>Packages</a>\n")
        self.write("_data/menu.yml", b"target: /releases/tag/v4.10.4\n")
        self.site = self.commit(self.wiki)

    def inventory(self, *args, reject=False):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = guidance.main(args)
        for value in (str(self.repo), "private-name", "example.invalid", "screenshot.png"):
            self.assertNotIn(value, out.getvalue() + err.getvalue())
        if reject:
            self.assertEqual(code, 1)
            self.assertEqual(out.getvalue(), "")
            self.assertTrue(err.getvalue())
        else:
            self.assertEqual((code, err.getvalue()), (0, ""))
            return json.loads(out.getvalue())

    def test_inventory_locates_committed_wiki_site_navigation_and_package_examples(self):
        args = ("--wiki", str(self.repo), self.wiki, "--site", str(self.repo), self.site)
        report = self.inventory(*args)
        self.assertTrue(report["manual_review_required"])
        self.assertFalse(report["published_pages_verified"] or report["release_acceptance"])
        wiki, site = report["inventories"]
        self.assertEqual((wiki["commit"], wiki["pages"], len(wiki["files"])), (self.wiki, 3, 4))
        self.assertEqual((site["commit"], site["pages"], len(site["files"])), (self.site, 4, 6))
        self.assertEqual(wiki["files"][0]["lines"], dict(release=[1], moving=[1], package=[1, 2],
                                                          command=[1], verification=[2]))
        self.assertEqual(wiki["files"][2]["lines"], dict(visual=[1]))
        self.assertEqual(wiki["files"][3]["kind"], "opaque")
        self.assertEqual(site["files"][3]["lines"], dict(release=[1]))
        self.assertEqual(site["files"][4]["lines"], dict(visual=[1], release=[2], package=[2]))
        for row in site["files"]:
            raw = guidance.sources._git(self.repo, "cat-file", "blob", row["blob"])
            self.assertEqual(row["sha256"], hashlib.sha256(raw).hexdigest())
        self.write("Deployment-Tutorial.md", b"edited working copy")
        self.assertEqual(self.inventory(*args), report)

    def test_dispositions_cover_every_file_marked_line_and_repeated_target_on_both_revisions(self):
        target = "https://example.invalid/releases/download/v4.10.4/private-name.deb"
        line = f"[First]({target}) [Second]({target})"
        self.write("blog/private-name.html", (line + "\n").encode())
        site = self.commit(self.site)
        args = ("--wiki", str(self.repo), self.wiki, "--site", str(self.repo), site)
        report = self.inventory(*args)
        wire = json.dumps(report["inventories"], sort_keys=True, separators=(",", ":")).encode()
        pin = hashlib.sha256(wire).hexdigest()
        self.assertEqual(report["inventory_sha256"], pin)
        wiki, website = report["inventories"]
        self.assertEqual((wiki["targets"], website["targets"]), (1, 3))
        target_pin = hashlib.sha256(target.encode()).hexdigest()
        version_pin = hashlib.sha256(b"v4.10.4").hexdigest()
        columns = [line.index(target) + 1, line.rindex(target) + 1]
        self.assertEqual(website["files"][4]["targets"], [
            dict(line=1, column=column, sha256=target_pin, version_sha256=version_pin) for column in columns])
        decisions = []
        for surface, length in (("wiki", 4), ("site", 6)):
            for entry in range(1, length + 1):
                locations = [(None, None)]
                if entry == 1:
                    locations.extend([(1, None), (1, 6), (2, None)])
                if entry == 3 or surface == "site" and entry == 4:
                    locations.append((1, None))
                if surface == "site" and entry == 5:
                    locations.extend([(1, None), (1, columns[0]), (1, columns[1])])
                for number, column in locations:
                    action = "retain" if column is None else "correct" if entry == 1 else "historical"
                    version = "v4.10.4" if action == "historical" else None
                    decisions.append(dict(surface=surface, entry=entry, line=number, column=column,
                                          action=action, version=version, reason="private-name review"))
        plan = dict(schema="syswarden.external-guidance-dispositions.v1", inventory_sha256=pin, decisions=decisions)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "dispositions.json"

        def options(document):
            data = json.dumps(document).encode()
            path.write_bytes(data)
            path.chmod(0o600)
            return ("--dispositions", directory.name, hashlib.sha256(data).hexdigest())

        selected = options(plan)
        checked = self.inventory(*args, *selected)
        self.assertEqual(checked["dispositions"], dict(retain=18, correct=2, historical=2))
        self.assertTrue(checked["manual_review_required"])
        self.assertFalse(checked["commands_verified"] or checked["release_acceptance"])
        for command in (args[:3], (*args, *selected), (*args[:-1], self.site)):
            self.inventory(*command, *selected, reject=True)
        for rows in (decisions[:-1], decisions + decisions[:1], decisions[::-1],
                     decisions[:1] + decisions[:1] + decisions[2:], decisions[:2] + decisions[3:]):
            self.inventory(*args, *options(plan | dict(decisions=rows)), reject=True)
        for change in (dict(version=None), dict(version="latest"), dict(version="v4.10.3"), dict(reason="  "),
                       dict(reason="x" + " " * 500), dict(action="approved"),
                       dict(line=True), dict(column=columns[0])):
            with self.subTest(field=next(iter(change))), patch.dict(decisions[-2], change):
                self.inventory(*args, *options(plan), reject=True)
        self.inventory(*args, *selected, reject=True)
        options(plan)
        path.chmod(0o644)
        self.inventory(*args, *selected, reject=True)
        options(plan)
        (path.parent / "unreviewed").touch()
        self.inventory(*args, *selected, reject=True)

    def test_rendered_links_match_literal_targets_and_browser_destinations_in_inventory_order(self):
        target = "https://example.invalid/releases/download/v4.10.4/private-name.deb"
        line = f"[First]({target}) [Second]({target})"
        self.write("Home.md", (line + "\n").encode())
        self.write("blog/private-name.html", b"<p>No package links here.</p>\n")
        wiki = self.commit(self.site)
        args = ("--wiki", str(self.repo), wiki, "--site", str(self.repo), self.site)
        report = self.inventory(*args)
        scope = report["inventory_sha256"]
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)

        def pin(name, data):
            wire = json.dumps(data).encode()
            path = Path(private.name) / name
            path.write_bytes(wire)
            path.chmod(0o600)
            return hashlib.sha256(wire).hexdigest()

        decisions = [dict(surface=surface, entry=entry, line=number, column=column,
                          action="retain", reason="synthetic review", version=None)
                     for (surface, entry, number, column), _ in guidance._positions(report["inventories"])]
        review = pin("dispositions.json", dict(schema="syswarden.external-guidance-dispositions.v1",
                                               inventory_sha256=scope, decisions=decisions))
        selected = ("--dispositions", private.name, review)
        relative = "/prod/linux/releases/v5.00.0/"
        entries = [dict(surface="wiki", entry=2, line=1, column=column, attribute=target, destination=target)
                   for column in (line.index(target) + 1, line.rindex(target) + 1)]
        entries.append(dict(surface="site", entry=5, line=2, column=10, attribute=relative,
                            destination="https://syswarden.io" + relative))
        document = dict(schema="syswarden.guidance-links.v1", inventory_sha256=scope,
                        dispositions_sha256=review, links=entries)

        def option(data):
            return ("--rendered-links", pin("links.json", data))

        with patch.dict(entries[2], destination="https://github.com" + relative):
            self.inventory(*args, *selected, *option(document), reject=True)
        extra = option(document)
        checked = self.inventory(*args, *selected, *extra)
        self.assertEqual(checked["rendered_links_compared"], 3)
        self.assertFalse(checked["remote_targets_verified"] or checked["published_pages_verified"])
        self.inventory(*args, *extra, reject=True)
        self.inventory(*args, *selected, *extra, *extra, reject=True)
        for change in (dict(links=entries[:-1]), dict(links=entries[::-1]), dict(links=entries + entries[:1]),
                       dict(dispositions_sha256="b" * 64), dict(inventory_sha256="b" * 64)):
            self.inventory(*args, *selected, *option(document | change), reject=True)
        for change in (dict(attribute=target.replace("v4.10.4", "latest")), dict(destination=target + "#other"),
                       dict(line=True), dict(column=entries[1]["column"])):
            with patch.dict(entries[0], change):
                self.inventory(*args, *selected, *option(document), reject=True)

    def command_copies(self, body, site_body):
        page = "~~~~text\n```sh\nignore\n```\n~~~~\n```bash\n" + body + "```\n"
        self.write("Home.md", page.encode())
        wiki = self.commit(self.site)
        self.write("Home.md", ("~~~sh\n" + site_body + "~~~\n```shell\n" + site_body + "```\n").encode())
        website = self.commit(wiki)
        args = ("--wiki", str(self.repo), wiki, "--site", str(self.repo), website)
        report = self.inventory(*args, "--command-inventory")
        self.assertEqual(self.inventory(*args)["inventory_sha256"], report["inventory_sha256"])
        commands = report["command_blocks"]
        self.assertEqual([(item["surface"], item["line"]) for item in commands],
                         [("wiki", 6), ("site", 1), ("site", 3 + site_body.count("\n"))])
        for item, text in zip(commands, (body, site_body, site_body), strict=True):
            self.assertEqual(item["sha256"], hashlib.sha256(text.encode()).hexdigest())
        return self.copy_inputs(args, website, report, [body, site_body, site_body])

    def copy_inputs(self, args, website, report, blocks):
        private = tempfile.TemporaryDirectory()
        self.addCleanup(private.cleanup)
        root = Path(private.name)

        def pin(name, data):
            wire = json.dumps(data).encode()
            path = root / name
            path.write_bytes(wire)
            path.chmod(0o600)
            return hashlib.sha256(wire).hexdigest()

        def prepare(current, examples=blocks):
            decisions = [dict(surface=surface, entry=entry, line=line, column=column,
                              action="retain", reason="synthetic review", version=None)
                         for (surface, entry, line, column), _ in guidance._positions(current["inventories"])]
            scope = current["inventory_sha256"]
            selection = pin("dispositions.json", dict(schema="syswarden.external-guidance-dispositions.v1",
                                                       inventory_sha256=scope, decisions=decisions))
            copies = [dict(surface=item["surface"], entry=item["entry"], line=item["line"], text=text)
                      for item, text in zip(current["command_blocks"], examples, strict=True)]
            document = dict(schema="syswarden.guidance-copies.v1", inventory_sha256=scope,
                            dispositions_sha256=selection, copies=copies)
            return ("--dispositions", private.name, selection), document

        def options(data):
            return ("--rendered-commands", pin("copies.json", data))

        return args, website, report, prepare, options

    def test_rendered_transfers_match_one_channel_and_the_ordered_promotion_requests(self):
        root = "https://syswarden.io/prod/linux/releases/"
        discovery = root + "latest/channel.json"
        release = root + "v5.00.0/"
        common = ["syswarden-update-manifest-v1.json", "syswarden-update-manifest-v1.json.sig",
                  "SHA256SUMS.txt", "syswarden-sbom.spdx.json"]
        package = "syswarden-base_5.00.0_amd64.deb"
        deb = [discovery, *(release + name for name in [package, *common, package + ".asc"])]
        rpm = [discovery, *(release + name for name in [*common, "syswarden-5.00.0-1.x86_64.rpm"])]

        def commands(urls):
            return "".join(f'curl -fsS -O "{url}" || exit 1\n' for url in urls)

        channel = "b" * 64

        def pin(urls):
            ordered = "".join(url + "\n" for url in urls).encode()
            return hashlib.sha256(b"syswarden.promotion-requests.v1\0" + bytes.fromhex(channel) + ordered).hexdigest()

        body = f'root="{root}"\n' + commands(deb).replace(root, "${root}")
        args, _, report, prepare, options = self.command_copies(body, commands(rpm))
        selected, plan = prepare(report)
        copies = options(plan)
        mode = "--promotion-transfers"
        match = (mode, channel, pin(deb), pin(rpm))
        checked = self.inventory(*args, *selected, *copies, *match)
        self.assertEqual(checked["rendered_transfers_compared"], 3)
        self.assertFalse(checked["commands_verified"] or checked["release_acceptance"])
        self.inventory(*args, *selected, *match, reject=True)
        self.inventory(*args, *selected, *copies, *match, *match, reject=True)
        for bad in ((channel,), (channel, pin(deb)), (channel, pin(deb), pin(rpm), pin(rpm)),
                    (channel, pin(deb), pin(rpm), "a" * 64), ("c" * 64, pin(deb), pin(rpm)),
                    (channel, pin(deb), pin(rpm[:1] + rpm[:0:-1])), (channel, pin(deb[1:]), pin(rpm))):
            self.inventory(*args, *selected, *copies, mode, *bad, reject=True)
        for urls in (deb[:1], deb[1:], [url.replace("5.00.0", "5.00.1") for url in deb]):
            with self.assertRaises(ValueError):
                guidance._compare_transfers([channel, pin(urls), pin(rpm)],
                                            [{"text": commands(urls)}, {"text": commands(rpm)}])

    def promotion_examples(self):
        channel = "b" * 64
        root = "https://syswarden.io/prod/linux/releases/"
        common = ["syswarden-update-manifest-v1.json", "syswarden-update-manifest-v1.json.sig",
                  "SHA256SUMS.txt", "syswarden-sbom.spdx.json"]
        pins, blocks = [], []
        for package in guidance.v5_acceptance.package_paths("v5.00.0")["packages"]:
            urls = [root + "latest/channel.json", package["url"], *(root + "v5.00.0/" + name for name in common)]
            if package["format"] == "deb":
                urls.append(package["url"] + ".asc")
            ordered = "".join(url + "\n" for url in urls).encode()
            scope = b"syswarden.promotion-requests.v1\0" + bytes.fromhex(channel)
            pins.append(hashlib.sha256(scope + ordered).hexdigest())
            text = 'prefix="https://syswarden.io/prod"\nroot="$prefix/linux/releases/"\n'
            text += "".join(f'curl -fsS -O "{url}" || exit 1\n' for url in urls).replace(root, "${root}")
            self.assertNotIn("/prod/linux/", text)
            self.assertFalse(guidance._package_urls_need_review(text))
            self.assertTrue(guidance._package_urls_need_review(text.replace("exit 1", "true", 1)))
            blocks.append(text)
        return channel, pins, blocks

    def test_promotion_matrix_requires_every_variant_even_with_split_release_paths(self):
        channel, pins, blocks = self.promotion_examples()
        def revision(examples, parent):
            page = "".join("~~~sh\n" + body + "~~~\n" for body in examples)
            self.write("Home.md", page.encode())
            return self.commit(parent)

        wiki = revision(blocks[:3], self.site)
        website = revision(blocks[3:] + blocks[:1], wiki)
        args = ("--wiki", str(self.repo), wiki, "--site", str(self.repo), website)
        report = self.inventory(*args, "--command-inventory")
        _, _, _, prepare, options = self.copy_inputs(args, website, report, blocks + blocks[:1])
        selected, plan = prepare(report)
        inputs = (*args, *selected, *options(plan))
        transfers = ("--promotion-transfers", channel, *pins)
        matrix = ("--complete-transfer-matrix", "v5.00.0")
        result = self.inventory(*inputs, *transfers, *matrix)
        self.assertEqual(result["complete_transfer_matrix"], "v5.00.0")
        self.assertEqual(result["rendered_transfers_compared"], 7)
        self.assertFalse(result["commands_verified"] or result["release_acceptance"])
        self.inventory(*inputs, *matrix, reject=True)
        self.inventory(*inputs, *transfers, *matrix, *matrix, reject=True)
        for version in ("v5.00.1", "latest", "v4.10.4"):
            self.inventory(*inputs, *transfers, matrix[0], version, reject=True)
        for i in range(6):
            # A matching rehearsal for a subset, even with repeated examples, cannot fill an omitted position.
            remaining = blocks[:i] + blocks[i + 1:]
            copies = [dict(text=text) for text in remaining + remaining[:1]]
            subset = [channel, *pins[:i], *pins[i + 1:]]
            self.assertEqual(guidance._compare_transfers(subset, copies), 6)
            with self.assertRaises(ValueError):
                guidance._compare_transfers(subset, copies, matrix[1])

    def test_active_package_links_match_all_six_promoted_selections_and_keep_history_separate(self):
        channel, pins, blocks = self.promotion_examples()
        version = "v5.00.0"
        urls = [item["url"] for item in guidance.v5_acceptance.package_paths(version)["packages"]]
        root = "https://syswarden.io/prod/linux/releases/"
        entries = []

        def revision(surface, examples, destinations, parent):
            page = ""
            for number, target in enumerate(destinations, 1):
                literal = target if surface == "wiki" else target.removeprefix("https://syswarden.io")
                page += f"[x]({literal})\n"
                entries.append(dict(surface=surface, entry=2, line=number, column=5,
                                    attribute=literal, destination=target))
            page += "".join("~~~sh\n" + body + "~~~\n" for body in examples)
            self.write("Home.md", page.encode())
            return self.commit(parent)

        self.write("blog/private-name.html", b"<p>No links.</p>\n")
        wiki = revision("wiki", blocks[:3], urls[:3], self.site)
        site = revision("site", blocks[3:], urls[3:] + [root + "latest/", root + version + "/SHA256SUMS.txt"], wiki)
        args = ("--wiki", str(self.repo), wiki, "--site", str(self.repo), site)
        report = self.inventory(*args, "--command-inventory")
        _, _, _, prepare, options = self.copy_inputs(args, site, report, blocks)
        selected, plan = prepare(report)
        directory = Path(selected[1])
        links = dict(schema="syswarden.guidance-links.v1", inventory_sha256=report["inventory_sha256"],
                     dispositions_sha256=selected[2], links=entries)
        wire = json.dumps(links).encode()
        path = directory / "links.json"
        path.write_bytes(wire)
        path.chmod(0o600)
        inputs = (*args, *selected, *options(plan), "--promotion-transfers", channel, *pins)
        matrix = ("--complete-transfer-matrix", version)
        rendered = ("--rendered-links", hashlib.sha256(wire).hexdigest())
        check = "--complete-link-matrix"
        result = self.inventory(*inputs, *matrix, *rendered, check)
        self.assertEqual(result["complete_link_matrix"], version)
        self.assertEqual(result["rendered_links_compared"], 8)
        self.assertFalse(result["remote_targets_verified"] or result["release_acceptance"])
        self.inventory(*inputs, *matrix, check, reject=True)
        self.inventory(*inputs, *rendered, check, reject=True)
        self.inventory(*inputs, *matrix, *rendered, check, check, reject=True)

        decisions = json.loads((directory / "dispositions.json").read_bytes())["decisions"]
        compare = guidance._compare_package_links
        for i in range(6):
            with self.assertRaises(ValueError):
                compare(entries[:i] + entries[i + 1:] + [entries[(i + 1) % 6]], decisions, plan["copies"], version)
        last = next(row for row in decisions if all(row[k] == entries[-1][k]
                    for k in ("surface", "entry", "line", "column")))
        for other in (urls[0] + "?other", urls[0].replace(version, "latest"), root + "v5.00.1/",
                      "https://example.invalid/releases/download/v4.10.4/package.deb"):
            with patch.dict(entries[-1], destination=other), self.assertRaises(ValueError):
                compare(entries, decisions, plan["copies"], version)
        with patch.dict(last, action="correct"), self.assertRaises(ValueError):
            compare(entries, decisions, plan["copies"], version)
        for old in ("v4.10.4", version, "v5.00.1"):
            archive = f"{guidance.REPOSITORY}/releases/download/{old}/syswarden_{old[1:]}_amd64.deb"
            with patch.dict(last, action="historical", version=old), patch.dict(
                    entries[-1], destination=archive):
                if old == "v4.10.4":
                    compare(entries, decisions, plan["copies"], version)
                else:
                    with self.assertRaises(ValueError):
                        compare(entries, decisions, plan["copies"], version)

    def test_historical_package_links_match_the_original_channel_and_exact_asset_names(self):
        _, _, examples = self.promotion_examples()
        version = "v5.00.1"
        copies = [dict(text=body.replace("5.00.0", "5.00.1")) for body in examples]
        selected = guidance.v5_acceptance.package_paths(version)["packages"]
        rows = [dict(surface="wiki", entry=1, line=n, column=1, destination=item["url"])
                for n, item in enumerate(selected, 1)]
        decisions = [dict(row, action="retain", version=None) for row in rows]
        position = dict(surface="site", entry=2, line=1, column=1)
        old = guidance.REPOSITORY + "/releases/download/v4.10.4/"
        prior = "https://syswarden.io/prod/linux/releases/v5.00.0/"
        deb = "syswarden_4.10.4_amd64.deb"
        apk = "syswarden-base_5.00.0_x86_64.apk"

        def compare(tag, target):
            guidance._compare_package_links(
                rows + [dict(position, destination=target)],
                decisions + [dict(position, action="historical", version=tag)], copies, version)

        for name in (deb, deb + ".asc", "syswarden-4.10.4-1.x86_64.rpm", "SHA256SUMS.txt"):
            compare("v4.10.4", old + name)
        for name in ("", apk, "syswarden-update-manifest-v1.json.sig"):
            compare("v5.00.0", prior + name)
        for target in (old + deb.replace("4.10.4", "4.10.3"), old + deb + "?other",
                       old + "copy/" + deb, old + "other.deb", old + apk,
                       "https://example.invalid/releases/download/v4.10.4/" + deb,
                       prior.replace("v5.00.0", "v4.10.4") + deb):
            with self.subTest(target=target), self.assertRaises(ValueError):
                compare("v4.10.4", target)
        for target in (prior + deb, prior + apk + "#other", old.replace("v4.10.4", "v5.00.0") + apk):
            with self.assertRaises(ValueError):
                compare("v5.00.0", target)

    def test_rendered_copies_require_every_exact_shell_block_on_the_pinned_revisions(self):
        body = 'verify "private-name" \\\n  --manifest pinned.json || exit 1\n'
        args, website, report, prepare, options = self.command_copies(body, body)
        selected, plan = prepare(report)
        extra = options(plan)
        checked = self.inventory(*args, *selected, *extra)
        self.assertEqual(checked["rendered_copies_compared"], 3)
        self.assertFalse(checked["commands_verified"] or checked["published_pages_verified"])
        self.inventory(*args, *extra, reject=True)
        self.inventory(*args, *selected, *extra, *extra, reject=True)
        rows = plan["copies"]
        for change in (dict(copies=rows[:-1]), dict(copies=rows[::-1]),
                       dict(dispositions_sha256="b" * 64), dict(inventory_sha256="c" * 64)):
            self.inventory(*args, *selected, *options(plan | change), reject=True)
        for change in (dict(line=True), dict(text=body.rstrip()), dict(text=body.replace("exit 1", "true")),
                       dict(text="$ " + body), dict(text=body.replace("\n", "\r\n"))):
            with patch.dict(rows[1], change):
                self.inventory(*args, *selected, *options(plan), reject=True)
        self.inventory(*args, *selected, *extra, reject=True)
        self.write("Home.md", ("```bash\n$ " + body + "```\n").encode())
        prompted = (*args[:-1], self.commit(website))
        review = self.inventory(*prompted, "--command-inventory")
        self.assertTrue(review["command_blocks"][-1]["possible_prompt"])
        selected, plan = prepare(review, [body, "$ " + body])
        self.inventory(*prompted, *selected, *options(plan), reject=True)
        self.write("Home.md", b"```sh\nunfinished\n")
        self.inventory(*args[:-1], self.commit(website), "--command-inventory", reject=True)

    def test_copied_downloads_require_one_immutable_release_and_exact_delivery_objects(self):
        root = "https://syswarden.io/prod/linux/releases/"
        discovery = root + "latest/channel.json"
        release = root + "v5.00.0/"
        manifest = release + "syswarden-update-manifest-v1.json"
        package = release + "syswarden-base_5.00.0_amd64.deb"
        verification = [manifest, manifest + ".sig", release + "SHA256SUMS.txt", release + "syswarden-sbom.spdx.json"]

        def compare(urls, rejected):
            body = "".join(f'curl -fsS -O "{url}" || exit 1\n' for url in urls)
            commands = []
            guidance._shell_blocks(("```sh\n" + body + "```\n").encode(), "wiki", 1, commands)
            self.assertEqual(commands[0]["package_urls_need_review"], rejected)
            self.assertNotIn(root, json.dumps(commands))
            copies = [dict(surface="wiki", entry=1, line=1, text=body)]
            data = dict(schema="syswarden.guidance-copies.v1", inventory_sha256="a" * 64,
                        dispositions_sha256="b" * 64, copies=copies)
            records = Mock()
            records.read.return_value = json.dumps(data).encode()
            guidance._compare_copies(records, "c" * 64, commands, "a" * 64, "b" * 64)

        compare([discovery, *verification, package, package + ".asc"], False)
        compare([*verification, release + "syswarden-5.00.0-1.x86_64.rpm"], False)
        compare([*verification, release + "syswarden_5.00.0_x86_64.apk"], False)
        compare(["https://example.invalid/releases/download/v4.10.4/private-name.deb"], False)
        compare(["https://example.invalid/product/linux/releases/download/v4.10.4/private-name.deb"], False)
        for invalid in (discovery, root + "latest/", package.replace("v5.00.0", "latest"),
                        manifest.replace("v5.00.0", "v5.00.1"), package.replace("_5.00.0", "_5.00.1"),
                        package.replace("syswarden.io", "example.invalid"), package.replace("amd64", "unknown"),
                        package.replace("https://", "http://"), package.replace("syswarden-base", "custom"),
                        package + "?download=1", "/prod/linux/releases/v5.00.0/",
                        "https://example.invalid/releases/download/v5.00.0/private-name.deb"):
            with self.subTest(target=invalid), self.assertRaises(ValueError):
                compare([discovery, *verification, invalid, package + ".asc"], True)
        with self.assertRaises(ValueError):
            compare([*verification, package, package + ".asc", discovery], True)

    def test_literal_transfers_require_one_package_and_its_complete_verification_set(self):
        root = "https://syswarden.io/prod/linux/releases/v5.00.0/"
        common = ["syswarden-update-manifest-v1.json", "syswarden-update-manifest-v1.json.sig",
                  "SHA256SUMS.txt", "syswarden-sbom.spdx.json"]

        def commands(names):
            return "".join(f'curl -fsS -O "{root}{name}" || exit 1\n' for name in names)

        for identity in ("syswarden", "syswarden-base"):
            for suffix in ("_5.00.0_amd64.deb", "-5.00.0-1.x86_64.rpm", "_5.00.0_x86_64.apk"):
                package = identity + suffix
                files = [*common, package]
                if suffix.endswith(".deb"):
                    files.append(package + ".asc")
                body = commands(files)
                with self.subTest(package=package):
                    self.assertFalse(guidance._package_urls_need_review(body))
                    for name in files:
                        self.assertTrue(guidance._package_urls_need_review(body.replace(commands([name]), "")))
                    for invalid in (body + commands([package]), body + commands(["syswarden_5.00.0_amd64.deb"]),
                                    body.replace("-fsS", "-fsSk"), body.replace("-fsS", "-sS"),
                                    body.replace("|| exit 1", "|| true"), body.replace("|| exit 1", "")):
                        self.assertTrue(guidance._package_urls_need_review(invalid))
        full = "syswarden_5.00.0_amd64.deb"
        base = "syswarden-base_5.00.0_amd64.deb"
        self.assertTrue(guidance._package_urls_need_review(commands([*common, full, base + ".asc"])))

    def test_rendered_download_constants_resolve_once_and_keep_one_immutable_package_version(self):
        declarations = ("root='https://syswarden.io/prod/linux/releases'\n"
                        "version=5.00.0\n"
                        'release="$root/v$version"\n'
                        'package="syswarden-base_${version}_amd64.deb"\n')
        discovery = 'curl -fsS -O "$root/latest/channel.json" || exit 1\n'
        manifest = 'curl -fsS -O "$release/syswarden-update-manifest-v1.json" || exit 1\n'
        download = 'curl -fsS -O "${release}/$package" || exit 1\n'
        extras = ('curl -fsS -O "$release/syswarden-update-manifest-v1.json.sig" || exit 1\n'
                  'curl -fsS -O "$release/SHA256SUMS.txt" || exit 1\n'
                  'curl -fsS -O "$release/syswarden-sbom.spdx.json" || exit 1\n'
                  'curl -fsS -O "$release/$package.asc" || exit 1\n')
        body = declarations + discovery + manifest + extras + download

        def compare(script, flagged):
            commands = []
            guidance._shell_blocks(("~~~sh\n" + script + "~~~\n").encode(), "site", 2, commands)
            self.assertEqual(commands[0]["package_urls_need_review"], flagged)
            self.assertEqual(commands[0]["sha256"], hashlib.sha256(script.encode()).hexdigest())
            self.assertNotIn("syswarden.io", json.dumps(commands))
            copies = [dict(surface="site", entry=2, line=1, text=script)]
            data = dict(schema="syswarden.guidance-copies.v1", inventory_sha256="a" * 64,
                        dispositions_sha256="b" * 64, copies=copies)
            records = Mock()
            records.read.return_value = json.dumps(data).encode()
            guidance._compare_copies(records, "c" * 64, commands, "a" * 64, "b" * 64)

        compare(body, False)
        compare(body.replace(discovery, ""), False)
        for invalid in (
                body + discovery, body.replace(discovery, discovery * 2), body.replace(extras, ""),
                body.replace("syswarden.io", "example.invalid"),
                body.replace("$release/", "$root/v5.00.1/"),
                body.replace("${version}", "5.00.1"), body.replace("5.00.0", "$(version)"),
                body.replace("version=5.00.0\n", ""), body.replace("v$version", "v$versionX"),
                body.replace(download, "version=5.00.1\n" + download),
                body.replace("$package", "${package:-other}"), body.replace('"$root/v$version"', "'$root/v$version'"),
                body.replace("|| exit 1", "|| true"), body.replace("-fsS", "-fsSk"),
                body.replace("$package", "$package" * 33), "version=5.00.0\n" + body):
            with self.subTest(script=invalid), self.assertRaises(ValueError):
                compare(invalid, True)

    def test_external_inventory_refuses_partial_results_and_unsafe_inputs(self):
        wiki = ("--wiki", str(self.repo), self.wiki)
        for args in ((), (*wiki, *wiki), (*wiki, "--site", str(self.repo), "HEAD"),
                     ("--wiki", "relative", self.wiki)):
            self.inventory(*args, reject=True)
        for name in ("_MAX_LINES", "_MAX_MARKERS"):
            with patch.object(guidance, name, 1):
                self.inventory(*wiki, reject=True)
        for raw in (b"\x00", b"\xff", b"version https://git-lfs.github.com/spec/v1\n"):
            self.write("blog/guide.html", raw)
            self.inventory(*wiki, "--site", str(self.repo), self.commit(), reject=True)
        (self.repo / "blog/guide.html").unlink()
        self.write("screenshot.png", b"version https://git-lfs.github.com/spec/v1\n")
        self.inventory(*wiki, "--site", str(self.repo), self.commit(), reject=True)
        self.write("screenshot.png", b"\x00opaque")
        (self.repo / "Home.md").unlink()
        self.inventory("--wiki", str(self.repo), self.commit(), reject=True)


if __name__ == "__main__":
    unittest.main()
