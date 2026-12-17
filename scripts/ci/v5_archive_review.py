"""Compare six authenticated archives with independently inspected private trees.

Called only inside the delivery reader after checking the exact signed header
inventory and updater signature. Do not execute package programs or scripts.
"""

from __future__ import annotations

import hashlib
import zlib

if __package__:
    from . import native_package_identity_evidence as identity
    from . import native_package_signature_gate as gate
    from . import v5_archive_members, v5_archive_rpm, v5_archive_tar
else:
    import native_package_identity_evidence as identity
    import native_package_signature_gate as gate
    import v5_archive_members
    import v5_archive_rpm
    import v5_archive_tar


SCHEMA = "syswarden-package-archive-result/v1"


def _transformation(native, family, name):
    # The qualification reader already checked exact keys, types, order,
    # filename uniqueness and the correspondence with the signed inventory.
    row, = (r for r in native[family + "_transformations"] if r["signed"]["name"] == name)
    return row


def _check_apk(data, row, epoch, prefix_size):
    prefix = row["signature_prefix"]
    original = row["unsigned"]
    if prefix_size != prefix["size"] or len(data) - prefix_size != original["size"]:
        raise ValueError("APK region size mismatch")
    signature_region = data[:prefix_size]
    entry, signature = identity.legacy.validate_apk_signature_archive(
        signature_region, row["key"]["public_key"], epoch,
    )
    if (entry != row["signature_entry"] or hashlib.sha256(signature).hexdigest() != row["signature_sha256"]
            or hashlib.sha256(signature_region).hexdigest() != prefix["sha256"]
            or hashlib.sha256(memoryview(data)[prefix_size:]).hexdigest() != original["sha256"]):
        raise ValueError("APK transformation mismatch")


def _compare(data, package, native):
    name = package["filename"]
    family = package["format"]
    if len(data) != package["size"] or hashlib.sha256(data).hexdigest() != package["sha256"]:
        raise ValueError("archive differs from the signed inventory")
    inventory = v5_archive_members.ArchiveInventory(family)
    if family == "deb":
        v5_archive_tar.read_deb(data, inventory.add)
    elif family == "rpm":
        row = _transformation(native, family, name)
        if v5_archive_rpm.read_rpm(data, inventory.add).document() != row["preserved_content"]:
            raise ValueError("RPM preserved content mismatch")
    elif family == "apk":
        row = _transformation(native, family, name)
        size = v5_archive_tar.read_apk(data, inventory.add)
        _check_apk(data, row, native["source_date_epoch"], size)
    else:
        raise ValueError("unsupported package format")
    if inventory.summary() != package["payload"]:
        raise ValueError("archive and export differ")


def compare(files, assets, packages, native, release):
    """Check all coordinates, including those outside the selected upgrade."""
    try:
        for item, expected in zip(packages, identity.identity_coordinates(release), strict=True):
            if (item["format"], item["filename"], item["package"]) != (
                    expected.family, expected.filename, expected.package_name):
                raise ValueError
            # Reopen through the same observer. Changed bytes or a replacement
            # inode are refused before decoding. Release one archive per call.
            _compare(files.read(assets / expected.filename, gate.MAX_PACKAGE_BYTES), item, native)
    except (OSError, EOFError, ValueError, RuntimeError, OverflowError, zlib.error):
        raise ValueError("native archive comparison failed") from None
