# Historical release verification

Historical records and release-specific replay tools retain their original
bytes and source identities. The current source tree does not reinterpret those
records as acceptance for a later candidate. Public release assets and Git
history remain unchanged.

Use the [source snapshot retaining the historical records](https://github.com/duggytuxy/syswarden/tree/1ac30f02b8ace476488cf122bd3010d370ea7106)
to locate release-specific verification tools and dated records. For replay,
check out the publication commit recorded for that release, rather than this
document snapshot. Each replay must retain the exact plan, package inventory, source binding,
workflow identity and cryptographic material recorded for that release. Do not
run an old plan against a new candidate or rename an old verdict.

The current stable release remains [v4.10.4](https://github.com/duggytuxy/syswarden/releases/tag/v4.10.4).
Its checksum manifest and signatures remain attached to that published release.
The [original publication record](https://github.com/duggytuxy/syswarden/blob/1ac30f02b8ace476488cf122bd3010d370ea7106/docs/releases/v4.10.4/README.md)
records the exact publication commit and verification commands. The original
v4.10.4 producer is available at its
[recorded publication commit](https://github.com/duggytuxy/syswarden/blob/c4bb1f7fdf48fd80652b6870af5babda0b16ad6e/.github/workflows/release-ivv-v4104.yml).
Fetch the
published assets unchanged and verify them against that original identity.

Use the workflows at each publication commit to replay the reviewed v4.10.0
through v4.10.4 plans. A later generation requires its own reviewed IVV plan,
protected acceptance and verification of its published assets.

## Historical RHEL installations

The published v4.10.4 package-owned RHEL RPM has a separate signing and
verification record. Its original assets remain available for verification.
Current source builds, including builds that still report v4.10.4, produce
only the standard RPM for RHEL-family systems. Offline image staging and the
package-owned RHEL image profile are retired.

Before migration or removal, compare the installed RPM identity and ownership
records with the original release records. Do not treat a historical
package-owned profile as a standard RPM. If the records are incomplete or
disagree, preserve the installation and administrator configuration until the
original profile can be established.
