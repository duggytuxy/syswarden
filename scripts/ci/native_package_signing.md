# Native package signing

The maintained Linux AMD64 package set is DEB, standard RPM and APK. The
protected signing workflow binds each package to its exact source commit,
release inventory, selected public key, native verification result and canonical
checksum seal. Standard RPM support includes RHEL, AlmaLinux and Rocky Linux.

The committed signature policy controls key identity, validity, revocation and
publication eligibility. The native gate uses isolated trust stores and rejects
unknown keys, substituted package bytes and malformed or stale evidence.
Publishing requires purpose `publishing`; a successful component check does not
grant release acceptance.

The reviewed bootstrap input is the exact original GitHub artifact ZIP. Its
reviewed size and SHA-256 must match before archive interpretation. Extraction
requires an absent destination and atomic publication without replacement.
The original archive and its complete checksum seal remain unchanged. The
standard package projection is checked independently against the unchanged
standard bundle verifier and the reviewed bootstrap provenance identity.

The protected candidate updater path requires identical product and producer
commits. It signs the standard package manifest, retains the detached DEB
signature and authenticates its descriptor with GitHub provenance. It grants no
release acceptance or publication authorization.

Every release needs its own reviewed IVV profile, exact source and artifact
bindings, required observations, protected acceptance and independent publisher
verification. The maintained profile registry has no implicit historical or v5
fallback. An absent reviewed profile fails closed. Package, signing and lifecycle
component tests remain intermediate evidence.

Historical replay uses the original source and original immutable inputs. See
[historical release verification](../../docs/maintainers/HISTORICAL_RELEASE_VERIFICATION.md).
