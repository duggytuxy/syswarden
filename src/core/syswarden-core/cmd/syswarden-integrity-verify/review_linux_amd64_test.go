package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
	"time"
)

func reviewDigest(data []byte) []byte {
	sum := sha256.Sum256(data)
	return hex.AppendEncode(nil, sum[:])
}

func recordedFixture(t *testing.T, at int64) (verifier, []byte) {
	t.Helper()
	proof, raw := issue(t, at, at+600, at+600, at+600)
	permit := permitFixture(t, proof, raw, os.Geteuid(), at-10, at+300)
	dir, root := privateAuditDirectory(t)
	v := verifier{
		proof: inputFile(t, proof, 0600), trusted: inputFile(t, raw, 0400),
		delivery: inputFile(t, permit, 0400), audit: dir,
		now: func() time.Time { return time.Unix(at, 1) },
	}
	if !v.verify() {
		t.Fatal("could not create the private record")
	}
	name := auditNames(t, root, 1)[0]
	// Simulate independent retention at recording time. The later
	// reader gets the original pin on its own protected descriptor.
	data, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	v.audit = nil
	v.reviewPin = inputFile(t, reviewDigest(data), 0600)
	v.review, err = root.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = v.review.Close() })
	return v, data
}

func TestIntegrityVerifierMatchesPinnedPrivateReview(t *testing.T) {
	at := time.Now().Unix() - 1
	v, raw := recordedFixture(t, at)
	check := func(ok bool, files ...*os.File) {
		t.Helper()
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestIntegrityVerifierProcess$", "--",
			"--trusted-fd=3", "--delivery-fd=4", "--review-fd=5", "--review-pin-fd=6")
		var stdout, stderr bytes.Buffer
		cmd.Stdin, cmd.ExtraFiles, cmd.Stdout, cmd.Stderr = v.proof, files, &stdout, &stderr
		err := cmd.Run()
		if ok {
			if err != nil || stdout.String() != "Private review matched the redacted statement. Delivery unconfirmed. Completeness unknown.\n" || stderr.Len() != 0 {
				t.Fatal("missing or unexpected private review verdict", err)
			}
		} else if err == nil || stdout.Len() != 0 || stderr.String() != failure {
			t.Fatal("disputed review released success or private details")
		}
	}
	check(true, v.trusted, v.delivery, v.review, v.reviewPin)
	check(false, v.trusted, v.delivery, v.review)
	check(false, v.trusted, v.delivery, v.review, inputFile(t, reviewDigest([]byte("other attempt")), 0400))
	check(false, v.trusted, v.delivery, v.review, v.review)
	check(false, v.trusted, v.delivery, v.review, inputFile(t, append(reviewDigest(raw), '\n'), 0400))

	var entry privateReview
	if err := json.Unmarshal(raw, &entry); err != nil {
		t.Fatal(err)
	}
	// Even a matching external digest cannot supply missing evidence or
	// authorize extra fields, a different recipient or an impossible time.
	deny := func(data []byte) {
		t.Helper()
		bad := v
		bad.review = inputFile(t, data, 0600)
		bad.reviewPin = inputFile(t, reviewDigest(data), 0400)
		if bad.verify() {
			t.Fatal("accepted disputed record under a matching pin")
		}
	}
	deny(bytes.Replace(raw, []byte("{"), []byte(`{"extra":0,`), 1))
	deny(bytes.Replace(raw, []byte("{"), []byte(`{"attempt":"ignored",`), 1))
	deny(append(bytes.Clone(raw), '\n'))
	deny(make([]byte, maxReviewBytes+1))
	for _, change := range []func(*privateReview){
		func(r *privateReview) { r.Attempt = "short" },
		func(r *privateReview) { r.Attempt = "/" + r.Attempt[1:] },
		func(r *privateReview) { r.RecipientSHA256 = r.ProofSHA256 },
		func(r *privateReview) { r.VerifierSHA256 = r.ProofSHA256 },
		func(r *privateReview) { r.ProofSHA256 = r.VerifierSHA256 },
		func(r *privateReview) { r.CheckedAt = time.Unix(at-11, 0).UTC() },
		func(r *privateReview) { r.CheckedAt = time.Unix(at-1, 0).UTC() },
		func(r *privateReview) { r.CheckedAt = r.CheckedAt.Add(time.Nanosecond) },
	} {
		bad := entry
		change(&bad)
		data, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		deny(data)
	}
	calls := 0
	v.now = func() time.Time {
		calls++
		if calls == 1 {
			return entry.CheckedAt
		}
		return time.Unix(at+300, 0)
	}
	if v.verify() || calls != 2 {
		t.Fatal("missed permit expiry during a second verification")
	}
	if b := readExact(v.review, int64(len(raw))); !bytes.Equal(b, raw) {
		t.Fatal("replay changed the original audit bytes")
	}
}

func TestIntegrityRetainedReviewStillRequiresAuthenticProof(t *testing.T) {
	v, raw := recordedFixture(t, 120)
	if !v.verify() {
		t.Fatal("positive control failed")
	}
	// Keep every digest consistent with a damaged transfer. A matching
	// private record and a fresh permit cannot replace proof verification.
	proof, err := os.ReadFile(v.proof.Name())
	if err != nil {
		t.Fatal(err)
	}
	trust, err := os.ReadFile(v.trusted.Name())
	if err != nil {
		t.Fatal(err)
	}
	var review privateReview
	if err := json.Unmarshal(raw, &review); err != nil {
		t.Fatal(err)
	}
	proof[len(proof)-1] ^= 1
	review.ProofSHA256 = string(reviewDigest(proof))
	data, err := json.Marshal(review)
	if err != nil {
		t.Fatal(err)
	}
	v.proof = inputFile(t, proof, 0600)
	v.delivery = inputFile(t, permitFixture(t, proof, trust, os.Geteuid(), 110, 420), 0400)
	v.review = inputFile(t, data, 0600)
	v.reviewPin = inputFile(t, reviewDigest(data), 0400)
	if v.verify() {
		t.Fatal("a retained record substituted for the proof signature")
	}
}
