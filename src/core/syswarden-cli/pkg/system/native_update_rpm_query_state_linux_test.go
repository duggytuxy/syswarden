//go:build linux

package system

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func nativeRPMQueryStateFixture(t *testing.T) *nativeRPMStateObservation {
	t.Helper()
	h := nativeRPMQueryHeader{Tags: map[string]nativeRPMQueryTag{}}
	for name, kind := range nativeRPMQueryTagKinds() {
		h.Tags[name] = nativeRPMQueryTag{Kind: kind, Strings: [][]byte{}, Numbers: []uint64{}}
	}
	text := func(name, value string) {
		v := h.Tags[name]
		v.Present = true
		v.Strings = [][]byte{[]byte(value)}
		h.Tags[name] = v
	}
	number := func(name string, value uint64) {
		v := h.Tags[name]
		v.Present = true
		v.Numbers = []uint64{value}
		h.Tags[name] = v
	}
	for name, value := range map[string]string{"NAME": "fixture", "VERSION": "1.2", "RELEASE": "3", "ARCH": "x86_64", "DIRNAMES": "/usr/lib/", "BASENAMES": "fixture", "TRANSFILETRIGGERNAME": "/usr/lib", "TRANSFILETRIGGERVERSION": "", "TRANSFILETRIGGERSCRIPTS": "exact script bytes\n", "TRANSFILETRIGGERSCRIPTPROG": "/bin/sh"} {
		text(name, value)
	}
	for name, value := range map[string]uint64{"DIRINDEXES": 0, "FILESTATES": 0, "TRANSFILETRIGGERFLAGS": 65536, "TRANSFILETRIGGERINDEX": 0, "TRANSFILETRIGGERSCRIPTFLAGS": 0, "TRANSFILETRIGGERPRIORITIES": 1000000} {
		number(name, value)
	}
	observation := &nativeRPMStateObservation{Schema: nativeRPMQueryProtocol, Headers: []nativeRPMQueryHeader{h}, Reasons: "fixture\t0\t1.2\t3\tx86_64\tuser\n", Runtime: []nativeRPMQueryImage{{Path: "/usr/bin/python3.12", SHA256: strings.Repeat("a", 64)}}, RuntimeParents: map[string]nativeRPMQueryIdentity{"/usr/bin": {Inode: 42}}, Source: map[string]nativeRPMQueryImage{"/var/lib/dnf/history.sqlite": {SHA256: strings.Repeat("b", 64)}}, Absent: map[string]bool{"/var/lib/dnf/history.sqlite-journal": true}, SourceParents: map[string]nativeRPMQueryIdentity{"/var/lib/dnf": {Inode: 43}}, RuntimeSHA256: strings.Repeat("c", 64)}
	if err := validateNativeRPMQueryHeaders(observation.Headers, observation.Reasons); err != nil {
		t.Fatal(err)
	}
	var err error
	observation.ProofSHA256, err = nativeRPMStateDigest(observation)
	if err != nil {
		t.Fatal(err)
	}
	return observation
}
func TestNativeRPMQueryStateRejectsIncompleteHeaderAssociations(t *testing.T) {
	mutations := map[string]func(*nativeRPMStateObservation){
		"missing-tag": func(s *nativeRPMStateObservation) { delete(s.Headers[0].Tags, "TRANSFILETRIGGERINDEX") },
		"unknown-tag": func(s *nativeRPMStateObservation) { s.Headers[0].Tags["UNKNOWN"] = nativeRPMQueryTag{} },
		"wrong-type": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERINDEX"]
			v.Kind = "strings"
			s.Headers[0].Tags["TRANSFILETRIGGERINDEX"] = v
		},
		"absent-with-value": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERINDEX"]
			v.Present = false
			s.Headers[0].Tags["TRANSFILETRIGGERINDEX"] = v
		},
		"outside-script-index": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERINDEX"]
			v.Numbers[0] = 1
			s.Headers[0].Tags["TRANSFILETRIGGERINDEX"] = v
		},
		"missing-script": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERSCRIPTS"]
			v.Present = false
			v.Strings = nil
			s.Headers[0].Tags["TRANSFILETRIGGERSCRIPTS"] = v
		},
		"missing-flags": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERFLAGS"]
			v.Numbers = nil
			s.Headers[0].Tags["TRANSFILETRIGGERFLAGS"] = v
		},
		"extra-priority": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERPRIORITIES"]
			v.Numbers = append(v.Numbers, 123)
			s.Headers[0].Tags["TRANSFILETRIGGERPRIORITIES"] = v
		},
		"file-index": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["DIRINDEXES"]
			v.Numbers[0] = 2
			s.Headers[0].Tags["DIRINDEXES"] = v
		},
		"path-traversal": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["BASENAMES"]
			v.Strings[0] = []byte("../fixture")
			s.Headers[0].Tags["BASENAMES"] = v
		},
		"different-nevra": func(s *nativeRPMStateObservation) { s.Reasons = "fixture\t1\t1.2\t3\tx86_64\tuser\n" },
		"extra-header":    func(s *nativeRPMStateObservation) { s.Headers = append(s.Headers, s.Headers[0]) },
		"unknown-reason":  func(s *nativeRPMStateObservation) { s.Reasons = "fixture\t0\t1.2\t3\tx86_64\tinvented\n" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s := nativeRPMQueryStateFixture(t)
			mutate(s)
			if err := validateNativeRPMQueryHeaders(s.Headers, s.Reasons); err == nil {
				t.Fatal("incomplete native header/reason graph admitted")
			}
		})
	}
}
func TestNativeRPMQueryStateProofBindsWholeObservation(t *testing.T) {
	original := nativeRPMQueryStateFixture(t)
	if err := requireNativeRPMStateProof(original.ProofSHA256, original); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*nativeRPMStateObservation){
		"extra-scriptlet": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["PREUNTRANS"]
			v.Present = true
			v.Strings = [][]byte{[]byte("extra native script bytes\n")}
			s.Headers[0].Tags["PREUNTRANS"] = v
		},
		"extra-scriptlet-interpreter": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["PREUNTRANSPROG"]
			v.Present = true
			v.Strings = [][]byte{[]byte("/bin/sh")}
			s.Headers[0].Tags["PREUNTRANSPROG"] = v
		},

		"runtime-file":   func(s *nativeRPMStateObservation) { s.Runtime[0].SHA256 = strings.Repeat("d", 64) },
		"runtime-parent": func(s *nativeRPMStateObservation) { s.RuntimeParents["/usr/bin"] = nativeRPMQueryIdentity{Inode: 99} },
		"source-file": func(s *nativeRPMStateObservation) {
			v := s.Source["/var/lib/dnf/history.sqlite"]
			v.Identity.Inode = 99
			s.Source["/var/lib/dnf/history.sqlite"] = v
		},
		"sidecar-absence": func(s *nativeRPMStateObservation) { delete(s.Absent, "/var/lib/dnf/history.sqlite-journal") },
		"source-parent": func(s *nativeRPMStateObservation) {
			s.SourceParents["/var/lib/dnf"] = nativeRPMQueryIdentity{Inode: 99}
		},
		"schema": func(s *nativeRPMStateObservation) { s.Schema = "invented" },
		"script-bytes": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERSCRIPTS"]
			v.Strings[0] = []byte("changed\n")
			s.Headers[0].Tags["TRANSFILETRIGGERSCRIPTS"] = v
		},
		"script-program": func(s *nativeRPMStateObservation) {
			v := s.Headers[0].Tags["TRANSFILETRIGGERSCRIPTPROG"]
			v.Strings[0] = []byte("/bin/other")
			s.Headers[0].Tags["TRANSFILETRIGGERSCRIPTPROG"] = v
		},
		"reason": func(s *nativeRPMStateObservation) { s.Reasons = "fixture\t0\t1.2\t3\tx86_64\tdependency\n" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			wire, _ := json.Marshal(original)
			var s nativeRPMStateObservation
			if err := json.Unmarshal(wire, &s); err != nil {
				t.Fatal(err)
			}
			mutate(&s)
			if err := requireNativeRPMStateProof(original.ProofSHA256, &s); err == nil {
				t.Fatal("stale native review proof admitted changed state")
			}
		})
	}
}

func TestNativeRPMQueryStatePreservesRootOwnershipAndRawScripts(t *testing.T) {
	state := nativeRPMQueryStateFixture(t)
	h := &state.Headers[0]
	dirs := h.Tags["DIRNAMES"]
	dirs.Strings[0] = []byte("/")
	h.Tags["DIRNAMES"] = dirs
	bases := h.Tags["BASENAMES"]
	bases.Strings[0] = []byte{}
	h.Tags["BASENAMES"] = bases
	scripts := h.Tags["TRANSFILETRIGGERSCRIPTS"]
	scripts.Strings[0] = []byte{'#', 0xff, '\n'}
	h.Tags["TRANSFILETRIGGERSCRIPTS"] = scripts
	if err := validateNativeRPMQueryHeaders(state.Headers, state.Reasons); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	var restored nativeRPMStateObservation
	if err := json.Unmarshal(raw, &restored); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored.Headers[0].Tags["TRANSFILETRIGGERSCRIPTS"].Strings[0], scripts.Strings[0]) {
		t.Fatal("native script bytes changed during wire roundtrip")
	}
	dirs.Strings[0] = []byte("/usr/")
	h.Tags["DIRNAMES"] = dirs
	if err := validateNativeRPMQueryHeaders(state.Headers, state.Reasons); err == nil {
		t.Fatal("empty non-root basename admitted")
	}
}

func TestNativeRPMQueryStateFinishUsesOnlyExplicitFixtureRoots(t *testing.T) {
	sourceRoot := nativeRPMQueryFixture(t)
	source := holdNativeRPMQueryFixture(t, sourceRoot)
	runtimeRoot := t.TempDir()
	physical := filepath.Join(runtimeRoot, "usr/bin/python3.12")
	if err := os.MkdirAll(filepath.Dir(physical), 0755); err != nil { // #nosec G301 -- Exact positive or adversarial permission metadata is required inside the private test fixture; changing it would invalidate the scenario.
		t.Fatal(err)
	}
	if err := os.WriteFile(physical, []byte("synthetic retained interpreter, never executed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := os.Open(physical) // #nosec G304 -- This path is confined to the test-owned temporary fixture or its deliberate replacement; it is not supplied by a running service or an administrator.
	if err != nil {
		t.Fatal(err)
	}
	info, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	id, err := nativeRPMQueryRuntimeInfo("/usr/bin/python3.12", info, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
	if err != nil {
		t.Fatal(err)
	}
	digest, err := nativeRPMQueryHash(file)
	if cleanupErr := file.Close(); cleanupErr != nil {
		t.Error("private fixture cleanup:", cleanupErr)
	}
	if err != nil {
		t.Fatal(err)
	}
	fixture := nativeRPMQueryStateFixture(t)
	reply := nativeRPMQueryReply{Schema: nativeRPMQueryProtocol, Rows: fixture.Reasons, Headers: fixture.Headers, Inputs: []nativeRPMQueryImage{{Path: "/usr/bin/python3.12", Identity: id, SHA256: digest}}}
	state, err := finishNativeRPMStateObservationAt(t.Context(), reply, source, runtimeRoot, uint32(os.Geteuid()), uint32(os.Getegid())) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range []struct {
		root    string
		parents map[string]nativeRPMQueryIdentity
	}{{sourceRoot, state.SourceParents}, {runtimeRoot, state.RuntimeParents}} {
		for name, got := range entry.parents {
			if !strings.HasPrefix(name, "/") || strings.HasPrefix(name, sourceRoot) || strings.HasPrefix(name, runtimeRoot) {
				t.Fatal("physical path escaped into canonical proof", name)
			}
			info, err := os.Lstat(nativeRPMQueryLogical(entry.root, name))
			if err != nil {
				t.Fatal(err)
			}
			want, err := nativeRPMQueryInfo(info, uint32(os.Geteuid()), uint32(os.Getegid()), true) // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
			if err != nil || got != want {
				t.Fatal("proof borrowed host parent identity", name, err)
			}
		}
	}
	if err := requireNativeRPMStateProof(state.ProofSHA256, state); err != nil {
		t.Fatal(err)
	}
	forged := *state
	forged.Schema = "arbitrary-recomputed-schema"
	forged.ProofSHA256 = ""
	forged.ProofSHA256, err = nativeRPMStateDigest(&forged)
	if err != nil {
		t.Fatal(err)
	}
	if err := requireNativeRPMStateProof(forged.ProofSHA256, &forged); err == nil {
		t.Fatal("recomputed unsupported query schema admitted")
	}
	if err := os.WriteFile(physical, []byte("changed retained implementation\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := finishNativeRPMStateObservationAt(t.Context(), reply, source, runtimeRoot, uint32(os.Geteuid()), uint32(os.Getegid())); err == nil { // #nosec G115 -- Linux UID/GID values originate from the kernel uint32 identity domain; the fixture preserves those exact identities.
		t.Fatal("changed runtime accepted by real proof builder")
	}
}
