package integrity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Public synthetic seed for the package witness, distinct from fixtureKey.
func packageFixtureKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x46}, ed25519.SeedSize))
}

func packageFixture(t *testing.T, scope Scope, head Head, changeSHA256 string, now time.Time, manager string) *PackageEvidence {
	t.Helper()
	key := packageFixtureKey()
	pub := key.Public().(ed25519.PublicKey)
	tx := fingerprint([]byte("fixture transaction " + manager))
	a := PackageAuthority{
		ScopeSHA256: head.ScopeSHA256, Manager: manager, KeyID: "package.fixture",
		PublicKey: pub, From: now.Add(-time.Hour), Until: now.Add(time.Hour),
	}
	p := PackageStatement{
		Schema: PackageSchema, Identity: scope.Identity, ScopeSHA256: head.ScopeSHA256,
		Generation: strconv.FormatUint(head.Generation, 10), RecordSHA256: head.RecordSHA256,
		ChangeSHA256: changeSHA256, Manager: manager, TransactionSHA256: tx,
		KeyID: a.KeyID, SignerSHA256: fingerprint(pub),
		IssuedAt: now.UTC().Format(time.RFC3339Nano), ExpiresAt: now.Add(PackageLifetime).UTC().Format(time.RFC3339Nano),
	}
	doc, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := PackageSigningMessage(doc)
	if err != nil {
		t.Fatal(err)
	}
	return &PackageEvidence{
		Document: doc, Signature: ed25519.Sign(key, msg), Authority: a, TransactionSHA256: tx,
	}
}

func TestIntegrityPackageAttribution(t *testing.T) {
	doc, sig, a, before, head := goldenApproval(t)
	if _, err := VerifyBaseline(doc, sig, a, before, head); err != nil {
		t.Fatal(err)
	}
	now := a.From.Add(time.Hour)
	change := fingerprint([]byte("fixture change"))
	for _, manager := range []string{"deb", "rpm", "apk"} {
		t.Run(manager, func(t *testing.T) {
			proof := packageFixture(t, a.Scope, head, change, now, manager)
			msg, err := PackageSigningMessage(proof.Document)
			if err != nil || !bytes.Equal(msg, append([]byte("syswarden/integrity/package/v1\x00"), proof.Document...)) {
				t.Fatal("package signing domain changed")
			}
			msg[len(msg)-1] ^= 1
			proof.Authority.From = now
			proof.Authority.Until = now.Add(PackageLifetime)
			for _, at := range []time.Time{now, now.Add(PackageLifetime - time.Nanosecond)} {
				got, tx := attributeChange(proof, a.Scope, head, change, at, a.PublicKey)
				if got != manager || tx != proof.TransactionSHA256 {
					t.Fatal("valid package attribution lost")
				}
			}
		})
	}
}

func TestIntegrityPackageRequiresIndependentEvidence(t *testing.T) {
	for _, name := range []string{
		"absent", "unpinned", "wrong-transaction", "wrong-change", "different-scope", "foreign-key-scope",
		"manager", "key-id", "missing-key", "wrong-key", "operator-key", "missing-operator", "signature",
		"short-signature", "approval-domain", "genesis", "initial-record", "generation", "record", "scope",
		"zero-time", "not-yet-valid", "expired", "late-authority", "early-revocation", "zero-authority",
	} {
		t.Run(name, func(t *testing.T) {
			_, _, a, before, head := goldenApproval(t)
			change := fingerprint([]byte("fixture change"))
			now := a.From.Add(time.Hour)
			proof := packageFixture(t, a.Scope, head, change, now, "deb")
			switch name {
			case "absent":
				proof = nil
			case "unpinned":
				proof.TransactionSHA256 = ""
			case "wrong-transaction":
				proof.TransactionSHA256 = fingerprint([]byte("other transaction"))
			case "wrong-change":
				change = fingerprint([]byte("other change"))
			case "different-scope":
				a.Scope.Paths[0] = "other.conf"
			case "foreign-key-scope":
				proof.Authority.ScopeSHA256 = fingerprint([]byte("other scope"))
			case "manager":
				proof.Authority.Manager = "apk"
			case "key-id":
				proof.Authority.KeyID = "unrelated"
			case "missing-key":
				proof.Authority.PublicKey = nil
			case "wrong-key":
				proof.Authority.PublicKey[0] ^= 1
			case "operator-key":
				// The package signature is correct but the roles share a key.
				a.PublicKey = bytes.Clone(proof.Authority.PublicKey)
			case "missing-operator":
				a.PublicKey = nil
			case "signature":
				proof.Signature[0] ^= 1
			case "short-signature":
				proof.Signature = proof.Signature[:1]
			case "approval-domain":
				proof.Signature = ed25519.Sign(packageFixtureKey(), append([]byte(signingDomain), proof.Document...))
			case "genesis":
				head = before
			case "initial-record":
				head.RecordSHA256 = before.RecordSHA256
				proof = packageFixture(t, a.Scope, head, change, now, "deb")
			case "generation":
				head.Generation++
			case "record":
				head.RecordSHA256 = fingerprint([]byte("different record"))
			case "scope":
				head.ScopeSHA256 = fingerprint([]byte("different scope"))
			case "zero-time":
				now = time.Time{}
			case "not-yet-valid":
				now = now.Add(-time.Nanosecond)
			case "expired":
				now = now.Add(PackageLifetime)
			case "late-authority":
				proof.Authority.From = now.Add(time.Second)
				now = now.Add(time.Minute)
			case "early-revocation":
				proof.Authority.Until = now.Add(PackageLifetime - time.Nanosecond)
			case "zero-authority":
				proof.Authority.From = time.Time{}
			}
			if manager, tx := attributeChange(proof, a.Scope, head, change, now, a.PublicKey); manager != "unknown" || tx != "" {
				t.Fatal("missing or unrelated evidence explained a change")
			}
		})
	}
}

func TestIntegrityPackageRejectsSignedScopeSubstitution(t *testing.T) {
	_, _, a, _, head := goldenApproval(t)
	now := a.From.Add(time.Hour)
	change := fingerprint([]byte("fixture change"))
	other := a.Scope
	other.Identity.Epoch = "other.epoch"
	proof := packageFixture(t, other, head, change, now, "rpm")
	if manager, tx := attributeChange(proof, a.Scope, head, change, now, a.PublicKey); manager != "unknown" || tx != "" {
		t.Fatal("digest alone accepted a different signed membership")
	}
}

func TestIntegrityPackageRejectsNoncanonicalStatements(t *testing.T) {
	_, _, a, _, head := goldenApproval(t)
	now := a.From.Add(time.Hour)
	change := fingerprint([]byte("fixture change"))
	p := packageFixture(t, a.Scope, head, change, now, "apk")
	replace := func(old, next string) []byte {
		t.Helper()
		if !bytes.Contains(p.Document, []byte(old)) {
			t.Fatal("invalid fixture substitution")
		}
		return bytes.Replace(p.Document, []byte(old), []byte(next), 1)
	}
	for name, data := range map[string][]byte{
		"nil": nil, "oversize": bytes.Repeat([]byte{' '}, MaxPackageStatementBytes+1),
		"unknown": replace("{", `{"approved":true,`), "duplicate": replace("{", `{"manager":"apk",`),
		"alias": replace("key_id", "KEY_ID"), "whitespace": append(bytes.Clone(p.Document), '\n'),
		"escape": replace(`"apk"`, `"\u0061pk"`), "schema": replace(PackageSchema, PackageSchema+"x"),
		"manager": replace(`"apk"`, `"APK"`), "generation": replace(`"generation":"1"`, `"generation":"01"`),
		"zero": replace(`"generation":"1"`, `"generation":"0"`), "missing-digest": replace(change, ""),
		"placeholder": replace(p.TransactionSHA256, strings.Repeat("0", 64)),
		"upper":       replace(change, strings.ToUpper(change)), "key-id": replace("package.fixture", "../key"),
		"time": replace("03:04:05Z", "03:04:05+00:00"), "window": replace("03:09:05Z", "03:09:05.000000001Z"),
		"empty-window": replace("03:09:05Z", "03:04:05Z"),
	} {
		t.Run(name, func(t *testing.T) {
			if msg, err := PackageSigningMessage(data); !errors.Is(err, ErrPackageStatement) || msg != nil {
				t.Fatal("invalid document reached an authorized signer")
			}
			alternate := *p
			alternate.Document = data
			alternate.Signature = ed25519.Sign(packageFixtureKey(), append([]byte(packageDomain), data...))
			if manager, tx := attributeChange(&alternate, a.Scope, head, change, now, a.PublicKey); manager != "unknown" || tx != "" {
				t.Fatal("a signature made malformed evidence acceptable")
			}
		})
	}
}
