"""Checks for historical input handling and prohibited reporting artifacts."""

import base64
import unittest

try:
    from scripts.ci import retired_reporting_inventory as inventory
except ModuleNotFoundError:
    import retired_reporting_inventory as inventory


class ReportingInventoryTests(unittest.TestCase):
    def test_synthetic_reporting_value_in_hex_and_base64_exports(self):
        marker = inventory.fixture_marker("ab" * 20)
        other = marker[:-1] + b"c"

        def encoded(data):
            yield data.hex().encode()
            yield data.hex().upper().encode()
            for encode in (base64.b64encode, base64.urlsafe_b64encode):
                for prefix in (b"", b"\xff", b"\xfb\xff"):
                    raw = encode(prefix + data + b"\x00\xff")
                    yield b'{"value":"' + raw + b'"}'
                    yield b"\xffabc" + raw.rstrip(b"=") + b"x\x00"
                    yield raw.replace(b"/", b"%252f").replace(b"_", b"%255f")

        for value in encoded(marker):
            with self.assertRaises(ValueError) as error:
                inventory.check_fixture_absence(b"private-sentinel " + value, marker)
            self.assertEqual(str(error.exception), "synthetic reporting value retained")
        for value in encoded(other):
            inventory.check_fixture_absence(value, marker)
        inventory.check_fixture_absence(b"\x00" + b"A" * ((1 << 20) - 1), marker)

    def test_product_source_inventory(self):
        rows = inventory.source_inventory()
        actual = {row["path"] for row in rows}
        self.assertTrue(inventory.HISTORICAL.issubset(actual))
        self.assertEqual(inventory.MIGRATION, {r["path"] for r in rows if r["purpose"] == "migration"})

    def test_clients_and_links_never_belong_in_runtime(self):
        for value in (b"ReportAbuseAsync", b"SetupAbuseIPDB", b"newAbuseHTTPClient",
                      b"AbuseReportLimiter", b"AbuseIPDB.com", b"/api/v2/report"):
            for name in inventory.BINARIES:
                path = "opt/syswarden/bin/" + name
                with self.subTest(value=value, name=name), self.assertRaises(ValueError):
                    inventory.inventory_entry(path, value, payload=True)

    def test_identifiers_are_confined_to_recognition(self):
        for value in (b"EnableAbuse", b"AbuseAPIKey", b"SYSWARDEN_ENABLE_ABUSE",
                      b"SYSWARDEN_ABUSE_API_KEY", b"integrations.abuseipdb.enabled"):
            with self.subTest(value=value):
                for name in ("docs/general.md", "src/main.go", "etc/settings", "opt/syswarden/bin/syswarden-tui"):
                    with self.assertRaises(ValueError):
                        inventory.inventory_entry(name, value)
                for name in inventory.MIGRATION:
                    self.assertEqual(inventory.inventory_entry(name, value)["purpose"], "migration")
                with self.assertRaises(ValueError):
                    inventory.inventory_entry("opt/syswarden/bin/syswarden-tui", value, payload=True)
        for name in ("src/telemetry/abuse.go", "src/telemetry/abuse_delivery.go", "src/abuseipdb.go"):
            with self.assertRaises(ValueError):
                inventory.inventory_entry(name, b"")
        self.assertIsNone(inventory.inventory_entry("signatures.json", b'"risk_category": "abuse"'))

    def test_plain_exports_preserve_unrelated_settings_and_events(self):
        for name, value in (
            ("recovered.log", b"event\tlocal only\r\nrisk category = abuse\n"),
            ("initial.log", "status \u2713\u00a0ready, usage 25%\n".encode()),
            ("repeated.config", b'[integrations.webhooks]\nenabled=true\napi_key="fixture"\n'),
            ("reloaded.config", rb'{"path":"\/api\/v2\/reporting","label":"loc\u0061l"}'),
            ("initial.log", b"x" * (1 << 20)),
        ):
            with self.subTest(name=name):
                self.assertIsNone(inventory.check_text_export(name, value))

    def test_nested_reporting_exports_and_package_inputs(self):
        for value in (
            rb'{"url":"api.abuse\u002569pdb.com"}',
            rb'["integrations"."abuse\u005cu0069pdb"]',
            rb'{"entry":"SYSWARDEN_ABUSE%255fAPI_KEY"}',
            rb'{"path":"%252fapi%252fv2%252freport"}',
            # A second pass must not erase a marker with a word boundary.
            rb'%2Fapi%2Fv2%2Freport%2561',
        ):
            data = b"private-sentinel " + value
            for name in ("restored.config", "restarted.log", "opt/share/defaults", "DEBIAN/postinst"):
                with self.subTest(name=name, value=value), self.assertRaises(ValueError) as error:
                    if name.endswith((".config", ".log")):
                        inventory.check_text_export(name, data)
                    else:
                        inventory.inventory_entry(name, b"\x00\xff" + data, payload=True)
                self.assertNotIn("private-sentinel", str(error.exception))
        for value in (rb'{"path":"%252fapi%252fv2%252freporting"}',
                      rb'{"input":"webhook%255fapi_key"}', rb'{"event":"local%2520abuse"}'):
            self.assertIsNone(inventory.check_text_export("restarted.log", value))
            self.assertIsNone(inventory.inventory_entry("etc/settings", value, payload=True))

    def test_refuse_nontext_and_hidden_export_characters(self):
        for value in (None, bytearray(b"log"), b"", b" \t\r\n", b"event\xff", b"event\rstatus",
                      b"x" * ((1 << 20) + 1), b"\xef\xbb\xbfevent", b"event\x1b[2K"):
            with self.assertRaises(ValueError):
                inventory.check_text_export("initial.log", value)
        for code in (0, 7, 8, 11, 12, 0x7f, 0x85, 0x200b, 0x2028, 0x2029, 0x202e, 0x2066, 0xfeff, 0xfffd):
            with self.subTest(code=code), self.assertRaises(ValueError):
                inventory.check_text_export("recovered.config", ("line" + chr(code) + "value").encode())
        # Only the text export helper imposes the UTF-8 profile.
        self.assertIsNone(inventory.inventory_entry("opt/file", b"\x00\xff", payload=True))

    def test_export_screening_includes_quoted_keys_and_encoded_paths(self):
        for value in (
            b"SYSWARDEN_ENABLE_ABUSE=0", b"newAbuseReportPayload", b"abuseReportTimeout",
            b"abuseCacheLock", b"initAbuse", b"POST /api/v2/report",
            rb'["integrations"."abuse\u0069pdb"]', rb'["integrations"."abuse\U00000049pdb"]',
            rb'{"line":"abuse\\u0069pdb"}', rb'{"path":"\/api\/v2\/report"}',
            rb"\x2Fapi\x2Fv2\x2Freport", b"%2fapi%2Fv2%2freport?test",
            b"api.abuse%69pdb.com", rb"SYSWARDEN_ABUSE\u005fAPI_KEY",
            "abuse\u0130pdb".encode(), rb"abuse\u0130pdb",
        ):
            for name in ("recovered.log", "reloaded.config"):
                with self.subTest(name=name, value=value):
                    with self.assertRaises(ValueError) as error:
                        inventory.check_text_export(name, b"private-sentinel " + value)
                    self.assertNotIn("private-sentinel", str(error.exception))


if __name__ == "__main__":
    unittest.main()
