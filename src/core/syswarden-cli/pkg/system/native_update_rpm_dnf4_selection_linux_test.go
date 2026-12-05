//go:build linux

package system

import (
	"strings"
	"testing"
)

func TestNativeRPMDNF4SelectionBindsSolvedPairAndReason(t *testing.T) {
	plan := nativeRPMConsumerInstalledFixture(t, false)
	state := plan.rpmState
	source, err := nativeRPMQueryNEVRA(state.Packages[0].Header)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := nativeRPMQueryNEVRA(state.Packages[1].Header)
	if err != nil {
		t.Fatal(err)
	}
	fixture := func() nativeRPMQueryReply {
		return nativeRPMQueryReply{
			Rows:     state.Reasons,
			Packages: state.Packages,
			Selection: &nativeRPMDNF4Selection{
				SourceArchive:    state.Packages[0].Input.Artifact.SHA256,
				CandidateArchive: state.Packages[1].Input.Artifact.SHA256,
				Reason:           "user",
				Rows:             []nativeRPMDNF4Row{{"upgrade", candidate}, {"upgraded", source}},
				RPMRows:          []nativeRPMDNF4Row{{"add", candidate}, {"remove", source}},
			},
		}
	}
	for _, reason := range []string{"user", "dependency"} {
		reply := fixture()
		reply.Rows = source + "\t" + reason + "\n"
		reply.Selection.Reason = reason
		if err := validateNativeRPMDNF4Selection(true, reply); err != nil {
			t.Fatal(err)
		}
	}
	if err := validateNativeRPMDNF4Selection(false, fixture()); err == nil {
		t.Fatal("journal inventory accepted a solver observation")
	}
	if err := validateNativeRPMDNF4Selection(false, nativeRPMQueryReply{}); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*nativeRPMQueryReply){
		"missing librpm actions":   func(r *nativeRPMQueryReply) { r.Selection.RPMRows = nil },
		"unrelated librpm removal": func(r *nativeRPMQueryReply) { r.Selection.RPMRows[1].Identity = "other" },
		"reinstall in librpm":      func(r *nativeRPMQueryReply) { r.Selection.RPMRows[0].Action = "reinstall" },
		"missing selection":        func(r *nativeRPMQueryReply) { r.Selection = nil },
		"missing role":             func(r *nativeRPMQueryReply) { r.Packages = r.Packages[:1] },
		"absent action":            func(r *nativeRPMQueryReply) { r.Selection.Rows = r.Selection.Rows[:1] },
		"additional action":        func(r *nativeRPMQueryReply) { r.Selection.Rows = append(r.Selection.Rows, r.Selection.Rows[0]) },
		"wrong source":             func(r *nativeRPMQueryReply) { r.Selection.SourceArchive = r.Selection.CandidateArchive },
		"wrong candidate":          func(r *nativeRPMQueryReply) { r.Selection.CandidateArchive = r.Selection.SourceArchive },
		"source role swap":         func(r *nativeRPMQueryReply) { r.Selection.Rows[1].Identity = candidate },
		"candidate arch": func(r *nativeRPMQueryReply) {
			r.Selection.Rows[0].Identity = strings.ReplaceAll(candidate, "x86_64", "i686")
		},
		"wrong action": func(r *nativeRPMQueryReply) { r.Selection.Rows[0].Action = "install" },
		"wrong reason": func(r *nativeRPMQueryReply) { r.Selection.Reason = "dependency" },
		"unsupported reason": func(r *nativeRPMQueryReply) {
			r.Selection.Reason = "group"
			r.Rows = source + "\tgroup\n"
		},
		"missing registration":   func(r *nativeRPMQueryReply) { r.Rows = "" },
		"duplicate registration": func(r *nativeRPMQueryReply) { r.Rows += r.Rows },
		"wrong installed header": func(r *nativeRPMQueryReply) { r.Rows = candidate + "\tuser\n" },
	}
	for name, modify := range tests {
		t.Run(name, func(t *testing.T) {
			reply := fixture()
			modify(&reply)
			if err := validateNativeRPMDNF4Selection(true, reply); err == nil {
				t.Fatal("invalid DNF4 preflight observation accepted")
			}
		})
	}
}

func TestNativeRPMDNF4ExactReinstallRoles(t *testing.T) {
	state := nativeRPMConsumerInstalledFixture(t, false).rpmState
	source := state.Packages[1]
	candidate := source
	source.Input.Role = "source"
	id, err := nativeRPMQueryNEVRA(candidate.Header)
	if err != nil {
		t.Fatal(err)
	}
	digest := source.Input.Artifact.SHA256
	reply := nativeRPMQueryReply{Rows: id + "\tuser\n", Packages: []nativeRPMQueryPackage{source, candidate}, Selection: &nativeRPMDNF4Selection{SourceArchive: digest, CandidateArchive: digest, Reason: "user", Rows: []nativeRPMDNF4Row{{"reinstall", id}, {"reinstalled", id}}, RPMRows: []nativeRPMDNF4Row{{"add", id}, {"remove", id}}}}
	if err := validateNativeRPMDNF4Selection(true, reply); err != nil {
		t.Fatal(err)
	}
	reply.Selection.Rows[0].Action = "upgrade"
	if validateNativeRPMDNF4Selection(true, reply) == nil {
		t.Fatal("reinstall accepted an upgrade action")
	}
	reply.Selection.Rows[0].Action = "reinstall"
	reply.Packages[1].Input.ManifestSHA256 = strings.Repeat("a", 64)
	if validateNativeRPMDNF4Selection(true, reply) == nil {
		t.Fatal("reinstall accepted another signed manifest")
	}
}
