"""Checks for historical input handling and prohibited reporting artifacts."""

import unittest

try:
    from scripts.ci import retired_reporting_inventory as inventory
except ModuleNotFoundError:
    import retired_reporting_inventory as inventory


class ReportingInventoryTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
