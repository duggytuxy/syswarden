//go:build linux && amd64

package capsule_test

import (
	"bytes"
	"testing"

	"syswarden-core/capsule"
)

func TestRedactionChecksPrivateObservations(t *testing.T) {
	e := projection()
	trust := provision(t, snapshot(e))
	primary := e.Observation
	rollback := capsule.Observation{Status: capsule.Present, StateSHA256: e.BeforeSHA256, EvidenceSHA256: digest([]byte("rollback"))}
	missing := capsule.Observation{Status: capsule.Missing}
	hidden := capsule.Observation{Status: capsule.Redacted}
	absent := capsule.Observation{Status: capsule.NotApplicable}
	for _, tc := range []struct {
		state            string
		before, result   capsule.Observation
		want, wantResult capsule.Observation
	}{
		{"pending", missing, absent, missing, absent},
		{"verified", primary, absent, hidden, absent},
		{"partial", primary, missing, hidden, missing},
		{"failed", primary, missing, hidden, missing},
		{"failed", missing, missing, missing, missing},
		{"rolled_back", primary, rollback, hidden, hidden},
		{"rolled_back", missing, rollback, missing, hidden},
	} {
		source := e
		source.State, source.Observation, source.RollbackResult = tc.state, tc.before, tc.result
		want := source
		want.Observation, want.RollbackResult = tc.want, tc.wantResult
		raw := sign(t, source, trust)
		projected, err := source.Redact()
		if err != nil || projected != want || source.Observation != tc.before || source.RollbackResult != tc.result {
			t.Fatal("redaction changed private evidence or invented a measurement", tc.state, err)
		}
		if _, err := capsule.Verify(raw, source, trust, 120); err != nil {
			t.Fatal("private verification changed after redaction", err)
		}
		out := sign(t, projected, trust)
		if !bytes.Equal(out, sign(t, want, trust)) {
			t.Fatal("changed the signed projection format")
		}
		r, err := capsule.Verify(out, want, trust, 120)
		if err != nil || !r.Authentic || r.Complete || r.Observation != tc.want.Status || r.RollbackResult != tc.wantResult.Status {
			t.Fatal("wrong signed disclosure", tc.state, err)
		}
		if source != want {
			refuse(t, raw, want, trust, 120)
		}
	}
	e.State, e.RollbackResult = "rolled_back", rollback
	for _, change := range []func(*capsule.Evidence){
		func(e *capsule.Evidence) { e.Observation = hidden },
		func(e *capsule.Evidence) { e.RollbackResult = hidden },
		func(e *capsule.Evidence) { e.Observation.Status = capsule.Missing },
		func(e *capsule.Evidence) { e.Observation.EvidenceSHA256 = e.PlanSHA256 },
		func(e *capsule.Evidence) { e.Observation.StateSHA256 = "" },
		func(e *capsule.Evidence) { e.RollbackResult.StateSHA256 = e.AfterSHA256 },
		func(e *capsule.Evidence) { e.RollbackResult.EvidenceSHA256 = e.Observation.EvidenceSHA256 },
		func(e *capsule.Evidence) { e.RollbackResult.EvidenceSHA256 = e.Observation.StateSHA256 },
		func(e *capsule.Evidence) { e.RollbackResult.EvidenceSHA256 = "" },
	} {
		bad := e
		change(&bad)
		if got, err := bad.Redact(); err != capsule.ErrEvidence || got != (capsule.Evidence{}) {
			t.Fatal("redaction concealed an invalid or unavailable private observation", err)
		}
	}
}
