package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"syswarden-core/capsule"
	v5 "syswarden-core/contracts/v5"
)

func issue(t *testing.T, at, disclosureEnd, grantEnd, freshEnd int64) ([]byte, []byte) {
	t.Helper()
	root, custodian, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}
	e := capsule.IntegrityCommitment{
		Identity:        v5.NodeIdentity{ClusterID: "test-cluster", NodeID: "test-node", Epoch: "test-epoch"},
		SelectionSHA256: digest([]byte("selection")), JournalSHA256: digest([]byte("journal")),
		BaselineSHA256: digest([]byte("baseline")), EventSHA256: digest([]byte("event")),
		FrameSHA256: digest([]byte("frame")), InputsSHA256: digest([]byte("inputs")),
		Revision: 7, ValidFrom: at - 60, ValidUntil: disclosureEnd,
	}
	s := capsule.Snapshot{
		Identity: e.Identity, Scope: capsule.IntegrityScope(e.SelectionSHA256),
		Signer: leaf, Generation: 1, Status: capsule.Active,
		NotBefore: at - 60, NotAfter: grantEnd, AsOf: at - 60, FreshUntil: freshEnd,
	}
	msg, err := capsule.IntegritySnapshotSigningMessage(s)
	if err != nil {
		t.Fatal(err)
	}
	trust := capsule.Trust{
		Root: root, SnapshotSHA256: digest(msg),
		Snapshot: s, Signature: ed25519.Sign(custodian, msg),
	}
	proof, err := capsule.SignIntegrity(e, trust, at, signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(trustedInputs{Schema: "syswarden.integrity-verifier.v1", Expected: e, Trust: trust})
	if err != nil {
		t.Fatal(err)
	}
	return proof, raw
}

func inputFile(t *testing.T, data []byte, mode os.FileMode) *os.File {
	t.Helper()
	dir, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	const name = "input"
	if err := dir.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
	if err := dir.Chmod(name, mode); err != nil {
		t.Fatal(err)
	}
	f, err := dir.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// Exercise the real descriptor numbers, wall clock, output and exit status.
func TestIntegrityVerifierProcess(t *testing.T) {
	const selector = "-test.run=^TestIntegrityVerifierProcess$"
	if len(os.Args) >= 3 && os.Args[1] == selector && os.Args[2] == "--" {
		os.Args = append(os.Args[:1], os.Args[3:]...)
		main()
		return
	}
	at := time.Now().UTC().Unix()
	proof, raw := issue(t, at, at+600, at+600, at+600)
	p, trusted := inputFile(t, proof, 0644), inputFile(t, raw, 0400)
	check := func(ok, extra bool, files ...*os.File) {
		t.Helper()
		cmd := exec.Command("/proc/self/exe", selector, "--", "--trusted-fd=3")
		if extra {
			cmd.Args = append(cmd.Args, "--now=100")
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdin, cmd.ExtraFiles, cmd.Stdout, cmd.Stderr = p, files, &stdout, &stderr
		err := cmd.Run()
		if ok {
			if err != nil || stdout.String() != "Authentic redacted integrity statement. Completeness unknown.\n" || stderr.Len() != 0 {
				t.Fatalf("unexpected success result: %v", err)
			}
		} else if err == nil || stdout.Len() != 0 || stderr.String() != "Integrity verification failed.\n" {
			t.Fatal("expected a generic failure and empty standard output")
		}
	}
	check(true, false, trusted)
	check(false, false)
	check(false, false, inputFile(t, raw, 0644))
	check(false, false, p)
	check(false, true, trusted)
	proof[0] ^= 1
	p = inputFile(t, proof, 0600)
	check(false, false, trusted)
}

func TestIntegrityVerifierExactInputs(t *testing.T) {
	proof, raw := issue(t, 120, 180, 190, 200)
	v := verifier{proof: inputFile(t, proof, 0600), trusted: inputFile(t, raw, 0600),
		now: func() time.Time { return time.Unix(130, 0) }}
	if !v.verify() {
		t.Fatal("canonical input refused")
	}
	out, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	for _, args := range [][]string{nil, {"--trusted-fd", "3"}, {"--trusted-fd=4"}, {"--trusted-fd=03"},
		{"--trusted-fd=3", "extra"}, {"--trusted-fd=3", "--trusted-fd=3"}} {
		if v.run(args, out, out) == 0 {
			t.Fatal("accepted alternate arguments")
		}
	}
	for _, bad := range [][]byte{
		nil, append(bytes.Clone(raw), '\n'), append(bytes.Clone(raw), raw...),
		bytes.Replace(raw, []byte("verifier.v1"), []byte("verifier.v2"), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"Schema"`), 1),
		bytes.Replace(raw, []byte(`"Revision":7`), []byte(`"Revision":7,"Revision":7`), 1),
		bytes.Replace(raw, []byte(`"Revision":7`), []byte(`"revision":7`), 1),
		bytes.Replace(raw, []byte(`"Revision":7`), []byte(`"Revision":8`), 1),
		bytes.Replace(raw, []byte(`"trust":{`), []byte(`"trust":{"extra":0,`), 1),
		bytes.Replace(raw, []byte("test-node"), []byte(`test-\u006eode`), 1),
		make([]byte, maxTrustedBytes+1),
	} {
		changed := v
		changed.trusted = inputFile(t, bad, 0600)
		if changed.verify() {
			t.Fatal("accepted malformed or substituted trust")
		}
	}
	for _, bad := range [][]byte{nil, proof[:len(proof)-1], append(bytes.Clone(proof), 0), make([]byte, capsule.MaxBytes+1)} {
		changed := v
		changed.proof = inputFile(t, bad, 0600)
		if changed.verify() {
			t.Fatal("accepted partial or excessive proof")
		}
	}
}

func TestIntegrityVerifierDescriptors(t *testing.T) {
	proof, raw := issue(t, 120, 180, 190, 200)
	v := verifier{proof: inputFile(t, proof, 0600), trusted: inputFile(t, raw, 0600),
		now: func() time.Time { return time.Unix(130, 0) }}
	for _, mode := range []os.FileMode{0640, 0604, 0620, 0700, 0000} {
		if err := v.trusted.Chmod(mode); err != nil {
			t.Fatal(err)
		}
		if v.verify() {
			t.Fatal("accepted nonprivate trust")
		}
	}
	if err := v.trusted.Chmod(0600); err != nil {
		t.Fatal(err)
	}
	for _, f := range []*os.File{v.proof, v.trusted} {
		if _, err := f.Seek(1, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		if v.verify() {
			t.Fatal("accepted an input at a nonzero offset")
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		writable, err := os.OpenFile(f.Name(), os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer writable.Close()
		if _, ok := inspect(writable, maxTrustedBytes, false); ok || v.write(writable, failure) {
			t.Fatal("admitted a writable input or overwrote an input")
		}
	}
	if !v.verify() {
		t.Fatal("input changed after refused writes")
	}
	if err := os.Link(v.trusted.Name(), v.trusted.Name()+".other"); err != nil {
		t.Fatal(err)
	}
	if v.verify() {
		t.Fatal("accepted multiply linked trust")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	device, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	for _, f := range []*os.File{r, device} {
		if _, ok := inspect(f, maxTrustedBytes, false); ok {
			t.Fatal("admitted a nonregular input")
		}
	}
	if readExact(v.proof, int64(len(proof)-1)) != nil || readExact(v.proof, int64(len(proof)+1)) != nil {
		t.Fatal("accepted an inexact read")
	}
}

func TestIntegrityVerifierClockAndFileChanges(t *testing.T) {
	for _, expiry := range [][3]int64{{150, 180, 190}, {180, 150, 190}, {180, 190, 150}} {
		proof, raw := issue(t, 120, expiry[0], expiry[1], expiry[2])
		v := verifier{proof: inputFile(t, proof, 0600), trusted: inputFile(t, raw, 0600)}
		for _, end := range []time.Time{time.Unix(149, 999999999), time.Unix(150, 0), time.Unix(130, 1)} {
			reads := 0
			v.now = func() time.Time {
				reads++
				if reads == 1 {
					return time.Unix(130, 2)
				}
				return end
			}
			if v.verify() != (end.Unix() == 149) || reads != 2 {
				t.Fatal("incorrect expiry or rollback handling")
			}
		}
	}
	proof, raw := issue(t, 120, 180, 190, 200)
	for _, changeTrust := range []bool{false, true} {
		v := verifier{proof: inputFile(t, proof, 0600), trusted: inputFile(t, raw, 0600)}
		changed := v.proof
		if changeTrust {
			changed = v.trusted
		}
		v.now = func() time.Time {
			// Still private and readable. Only the metadata comparison
			// distinguishes this input from the one read a moment ago.
			if err := changed.Chmod(0400); err != nil {
				t.Fatal(err)
			}
			return time.Unix(130, 0)
		}
		if v.verify() {
			t.Fatal("accepted a changed input")
		}
	}
}
