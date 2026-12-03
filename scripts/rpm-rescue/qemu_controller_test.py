"""Regression coverage for binding the cold return to the original stopped receipt."""
import unittest
from unittest.mock import Mock

from qemu_controller import LocalQemuController


class ColdReturnBindingTest(unittest.TestCase):
    def setUp(self):
        self.controller = LocalQemuController("unused-test-image")
        self.controller.signer = Mock()
        self.controller.check = Mock()
        self.controller.signer.reply.side_effect = lambda wire: wire
        self.controller.filesystem = "2" * 64
        self.nonce = 0

    def request(self, boot, step, approval, binding=()):
        protocol = "syswarden-local-rpm-rescue-return/v1" if binding else "syswarden-local-rpm-rescue-session/v1"
        boot_id = {"ordinary": "3", "rescue": "4", "return": "5"}[boot] * 64
        self.nonce += 1
        fields = [protocol, step, "1" * 64, self.controller.filesystem, boot_id,
                  "6" * 64, "7" * 64, approval, *binding, format(self.nonce, "064x")]
        return self.controller.request((":".join(fields) + "\n").encode(), boot)

    def test_return_requires_retained_stopped_receipt(self):
        own = ["8" * 64, "9" * 64, "a" * 64]
        scope = "b" * 64
        self.controller.boots.append(["ordinary", None])
        self.request("ordinary", "ordinary", "0" * 64)
        self.controller.boots.append(["rescue", None])
        self.request("rescue", "verify", "c" * 64)
        with self.assertRaises(RuntimeError):
            self.request("rescue", "pending", scope, own)
        for stage in ("apply", "resolved", "pre-transaction", "pre-install", "post-install", "pre-remove", "post-remove"):
            self.request("rescue", stage, scope)
        self.request("rescue", "pending", scope, own)
        self.controller.boots.append(["return", None])
        self.request("return", "return", scope)
        self.request("return", "return", scope, own)
        signed = self.controller.signer.reply.call_count
        for index in range(len(own)):
            other = own.copy()
            other[index] = "d" * 64
            with self.assertRaises(RuntimeError):
                self.request("return", "return", scope, other)
        self.assertEqual(self.controller.signer.reply.call_count, signed)


if __name__ == "__main__":
    unittest.main()
