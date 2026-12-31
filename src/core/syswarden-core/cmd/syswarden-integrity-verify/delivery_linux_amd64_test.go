package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"syswarden-core/capsule"
)

func permitFixture(t *testing.T, data, raw []byte, uid int, start, end int64) []byte {
	t.Helper()
	digest := func(b []byte) string {
		h := sha256.Sum256(b)
		return hex.EncodeToString(h[:])
	}
	g := capsule.IntegrityDeliveryGrant{
		RecipientSHA256: digest([]byte("fixture audience")), VerifierSHA256: digest(raw),
		ProofSHA256: digest(data), Now: time.Unix(start, 0),
	}
	permit, err := capsule.EncodeIntegrityDeliveryPermit(g, uid, end)
	if err != nil {
		t.Fatal(err)
	}
	return permit
}

func TestIntegrityVerifierOfflinePermit(t *testing.T) {
	at, uid := time.Now().Unix(), os.Geteuid()
	proof, raw := issue(t, at, at+600, at+600, at+600)
	p, trusted := inputFile(t, proof, 0600), inputFile(t, raw, 0400)
	grant := permitFixture(t, proof, raw, uid, at-1, at+300)
	check := func(ok bool, files ...*os.File) {
		t.Helper()
		cmd := exec.Command("/proc/self/exe", "-test.run=^TestIntegrityVerifierProcess$", "--", "--trusted-fd=3", "--delivery-fd=4")
		var stdout, stderr bytes.Buffer
		cmd.Stdin, cmd.ExtraFiles, cmd.Stdout, cmd.Stderr = p, files, &stdout, &stderr
		err := cmd.Run()
		if ok {
			if err != nil || stdout.String() != deliverySuccess || stderr.Len() != 0 {
				t.Fatal("private permit did not verify", err)
			}
		} else if err == nil || stdout.Len() != 0 || stderr.String() != failure {
			t.Fatal("a disputed permit released a result or private details")
		}
	}
	check(true, trusted, inputFile(t, grant, 0400))
	check(false, trusted)
	check(false, trusted, trusted)
	check(false, trusted, inputFile(t, grant, 0644))
	for _, bad := range [][]byte{
		permitFixture(t, proof, raw, uid^1, at-1, at+300),
		permitFixture(t, proof, raw, uid, at-300, at),
		permitFixture(t, proof, []byte("another verifier"), uid, at-1, at+300),
		permitFixture(t, []byte("another proof"), raw, uid, at-1, at+300),
	} {
		check(false, trusted, inputFile(t, bad, 0600))
	}
}

func TestIntegrityVerifierRechecksAllDescriptorsAtRelease(t *testing.T) {
	proof, raw := issue(t, 120, 180, 190, 200)
	grant := permitFixture(t, proof, raw, os.Geteuid(), 125, 135)
	v := verifier{proof: inputFile(t, proof, 0600), trusted: inputFile(t, raw, 0600), delivery: inputFile(t, grant, 0600)}
	// Isolate the byte check from metadata and offset changes.
	inputs := verificationInputs{{file: v.trusted, limit: maxTrustedBytes, private: true}}
	defer inputs.wipe()
	if !inputs.load() {
		t.Fatal("could not load a private fixture")
	}
	inputs[0].data[0] ^= 1
	if _, ok := inputs.recheck(time.Now); ok {
		t.Fatal("released bytes that differ from the original descriptor")
	}
	for _, file := range []*os.File{v.proof, v.trusted, v.delivery} {
		calls := 0
		v.now = func() time.Time {
			calls++
			if calls == 2 {
				if _, err := file.Seek(1, io.SeekStart); err != nil {
					t.Fatal(err)
				}
			}
			return time.Unix(130, 0)
		}
		if v.verify() || calls != 2 {
			t.Fatal("released a result after a final descriptor change")
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
	}
	for _, end := range []time.Time{time.Unix(130, 0), time.Unix(134, 999999999), time.Unix(135, 0)} {
		calls := 0
		v.now = func() time.Time {
			calls++
			if calls == 1 {
				return time.Unix(130, 1)
			}
			return end
		}
		if v.verify() != (end.Unix() == 134) || calls != 2 {
			t.Fatal("incorrect permit rollback or expiration decision")
		}
	}
	out, err := os.OpenFile(v.delivery.Name(), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = out.Close() }()
	if v.write(out, failure) || v.write(out, deliverySuccess) {
		t.Fatal("used the permit as a diagnostic or report destination")
	}
	v.delivery = nil
	calls := 0
	v.now = func() time.Time {
		calls++
		if calls == 2 {
			if err := v.trusted.Chmod(0400); err != nil {
				t.Fatal(err)
			}
		}
		return time.Unix(130, 0)
	}
	if v.verify() || calls != 2 {
		t.Fatal("ordinary mode missed a final trust change")
	}
}
