//go:build linux

package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	enforcementList      = "-j list tables"
	enforcementInput     = "-jt list table inet syswarden"
	enforcementIngress   = "-jt list table netdev syswarden_hw_drop"
	enforcementMeta      = `{"metainfo":{"version":"1.1.6","release_name":"Commodore Bullmoose #7","json_schema_version":1}}`
	enforcementInputID   = `{"table":{"family":"inet","name":"syswarden","handle":2}}`
	enforcementIngressID = `{"table":{"family":"netdev","name":"syswarden_hw_drop","handle":1}}`
)

func enforcementDocument(entries ...string) string {
	return `{"nftables":[` + strings.Join(append([]string{enforcementMeta}, entries...), ",") + `]}`
}

type enforcementFixture struct {
	t             *testing.T
	lock          string
	output        map[string]string
	commands      []string
	fail          string
	failWitness   int
	before, after nftListReadback
	onRead        func()
}

func newEnforcementFixture(t *testing.T) *enforcementFixture {
	t.Helper()
	lock := filepath.Join(t.TempDir(), "runtime.lock")
	if err := os.WriteFile(lock, []byte("unchanged"), 0600); err != nil {
		t.Fatal(err)
	}
	input := enforcementDocument(enforcementInputID,
		`{"set":{"family":"inet","table":"syswarden","name":"banned_ips","handle":1,"type":"ipv4_addr","flags":["interval","timeout"]}}`,
		`{"set":{"family":"inet","table":"syswarden","name":"banned_ips6","handle":2,"type":"ipv6_addr","flags":["interval","timeout"]}}`,
		`{"chain":{"family":"inet","table":"syswarden","name":"stateful_protect","handle":3,"type":"filter","hook":"input","prio":-10,"policy":"drop"}}`,
		`{"rule":{"family":"inet","table":"syswarden","chain":"stateful_protect","handle":4,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@banned_ips"}},{"counter":{"packets":1,"bytes":42}},{"drop":null}]}}`,
		`{"rule":{"family":"inet","table":"syswarden","chain":"stateful_protect","handle":5,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@banned_ips6"}},{"counter":{"packets":0,"bytes":0}},{"drop":null}]}}`)
	ingress := strings.NewReplacer(enforcementInputID, enforcementIngressID,
		`"inet"`, `"netdev"`, `"syswarden"`, `"syswarden_hw_drop"`,
		"stateful_protect", "ingress_frontline",
		`"hook":"input","prio":-10,"policy":"drop"`, `"hook":"ingress","prio":-500,"policy":"accept","dev":"sw0"`,
		`{"counter":{"packets":1,"bytes":42}},`, "", `{"counter":{"packets":0,"bytes":0}},`, "").Replace(input)
	state := nftListReadback{Generation: 7, Epoch: nftRemovalEpoch{BootID: "fixture", Device: 3, Inode: 1}}
	return &enforcementFixture{t: t, lock: lock, before: state, after: state,
		output: map[string]string{enforcementList: enforcementDocument(enforcementInputID, enforcementIngressID),
			enforcementInput: input, enforcementIngress: ingress}}
}

func (f *enforcementFixture) Run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	command := strings.Join(args, " ")
	deadline, bounded := ctx.Deadline()
	raw, known := f.output[command]
	if !known || stdin != nil || !bounded || time.Until(deadline) > enforcementTimeout {
		f.t.Fatal("unexpected, mutating or unbounded observer command", command)
	}
	f.commands = append(f.commands, command)
	if f.onRead != nil {
		f.onRead()
		f.onRead = nil
	}
	if command == f.fail {
		return []byte(raw), errors.New("private observation failure")
	}
	return []byte(raw), nil
}

func (f *enforcementFixture) check(ctx context.Context, generation uint32, input, ingress string) FirewallStructure {
	f.t.Helper()
	f.commands = nil
	factory := func(path string) (nftCommandRunner, error) {
		if path != "/usr/sbin/nft" {
			f.t.Fatal("unexpected executable", path)
		}
		return f, nil
	}
	reads := 0
	witness := func(context.Context) (*nftListReadback, error) {
		reads++
		if reads == f.failWitness {
			return nil, errors.New("private generation failure")
		}
		if reads == 1 {
			return &f.before, nil
		}
		return &f.after, nil
	}
	sample, err := observeFirewallStructureWith(ctx, f.lock, factory, witness)
	got, in, ing := sample.Generation, sample.Input, sample.Ingress
	if generation == 0 && sample.Forward != "unknown" {
		f.t.Fatal("failed observation exposed forward state")
	}
	if got != generation || in != input || ing != ingress ||
		generation == 0 && err != errEnforcementUnavailable || generation != 0 && (err != nil || reads != 2) {
		f.t.Fatalf("got (%d, %s, %s, %v) after %d generation reads, expected (%d, %s, %s)", got, in, ing, err, reads, generation, input, ingress)
	}
	return sample
}

func TestEnforcementFreshReadAfterLossAndRestoration(t *testing.T) {
	f := newEnforcementFixture(t)
	ctx := t.Context()
	f.check(ctx, 7, "matched", "matched")
	if !slices.Equal(f.commands, []string{enforcementList, enforcementInput, enforcementIngress}) {
		t.Fatal("unexpected observation scope", f.commands)
	}
	f.before.Generation, f.after.Generation = 8, 8
	f.output[enforcementList] = enforcementDocument(enforcementInputID)
	f.check(ctx, 8, "matched", "missing")
	if !slices.Equal(f.commands, []string{enforcementList, enforcementInput}) {
		t.Fatal("missing table was probed")
	}
	f.output[enforcementList] = enforcementDocument(`{"table":{"family":"inet","name":"elsewhere","handle":9}}`)
	f.check(ctx, 8, "missing", "missing")
	if !slices.Equal(f.commands, []string{enforcementList}) {
		t.Fatal("unrelated table was read")
	}
	f.output[enforcementList] = enforcementDocument(enforcementIngressID)
	f.check(ctx, 8, "missing", "matched")
	f.output[enforcementList] = enforcementDocument(enforcementInputID, enforcementIngressID)
	f.fail = enforcementIngress
	f.check(ctx, 0, "unknown", "unknown")
	f.fail = ""
	f.before.Generation, f.after.Generation = 10, 10
	f.check(ctx, 10, "matched", "matched")
}

func TestEnforcementGeneratedLayouts(t *testing.T) {
	f := newEnforcementFixture(t)
	for _, fixture := range fixtureNFTCurrentFiles(t) {
		ids := []string{}
		for command, raw := range map[string][]byte{enforcementInput: fixture.InetJSON, enforcementIngress: fixture.NetdevJSON} {
			var doc mutableNFTVerificationDocument
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			for _, wrapper := range doc.NFTables {
				if set, ok := wrapper["set"].(map[string]any); ok {
					delete(set, "elem")
				}
				if _, ok := wrapper["table"]; ok {
					id, err := json.Marshal(wrapper)
					if err != nil {
						t.Fatal(err)
					}
					ids = append(ids, string(id))
				}
			}
			f.output[command] = string(marshalMutableNFTVerificationFixture(t, doc))
		}
		f.output[enforcementList] = enforcementDocument(ids...)
		f.check(t.Context(), 7, "matched", "matched")
		for command, family := range map[string]string{enforcementInput: "inet", enforcementIngress: "netdev"} {
			f.output[command] = withEnforcementControlPlane(t, f.output[command], family)
		}
		f.check(t.Context(), 7, "matched", "matched")
		for _, command := range []string{enforcementInput, enforcementIngress} {
			original := f.output[command]
			f.output[command] = strings.Replace(original, `"right":546`, `"right":547`, 1)
			if command == enforcementInput {
				f.check(t.Context(), 7, "mismatch", "matched")
			} else {
				f.check(t.Context(), 7, "matched", "mismatch")
			}
			for _, name := range []string{"syswarden_whitelist", "syswarden_whitelist6", "syswarden_whitelist_ports", "syswarden_whitelist_ports6"} {
				f.output[command] = strings.Replace(original, `"name":"`+name+`"`, `"name":"other"`, 1)
				f.check(t.Context(), 0, "unknown", "unknown")
			}
			f.output[command] = original
		}
		f.output[enforcementIngress] = strings.Replace(f.output[enforcementIngress], `"target":"ipv6-control-plane"`, `"target":"other"`, 1)
		f.check(t.Context(), 7, "matched", "mismatch")
	}
}

func generatedIngressObservation(t *testing.T) mutableNFTVerificationDocument {
	t.Helper()
	var doc mutableNFTVerificationDocument
	if err := json.Unmarshal(fixtureNFTCurrentFiles(t)[0].NetdevJSON, &doc); err != nil {
		t.Fatal(err)
	}
	for _, entry := range doc.NFTables {
		if set, ok := entry["set"].(map[string]any); ok {
			delete(set, "elem")
		}
		if table, ok := entry["table"].(map[string]any); ok {
			table["handle"] = 1
		}
	}
	return doc
}

func TestEnforcementIngressLoggingPair(t *testing.T) {
	f := newEnforcementFixture(t)
	doc := generatedIngressObservation(t)
	for _, missing := range []string{"", "@banned_ips", "@banned_ips6", "both", ""} {
		next := doc
		next.NFTables = slices.DeleteFunc(slices.Clone(doc.NFTables), func(entry map[string]any) bool {
			rule, _ := entry["rule"].(map[string]any)
			expr, _ := rule["expr"].([]any)
			if rule["chain"] != "ingress_frontline" || len(expr) != 3 {
				return false
			}
			first, _ := expr[0].(map[string]any)
			match, _ := first["match"].(map[string]any)
			right, _ := match["right"].(string)
			return (right == "@banned_ips" || right == "@banned_ips6") && (right == missing || missing == "both")
		})
		want := "matched"
		removed := 0
		if missing == "both" {
			removed = 2
		} else if missing != "" {
			removed, want = 1, "mismatch"
		}
		if len(doc.NFTables)-len(next.NFTables) != removed {
			t.Fatal("unexpected generated logging profile")
		}
		f.output[enforcementIngress] = string(marshalMutableNFTVerificationFixture(t, next))
		f.check(t.Context(), 7, "matched", want)
	}
}

func TestEnforcementPersistentIngressPair(t *testing.T) {
	f := newEnforcementFixture(t)
	doc := generatedIngressObservation(t)
	var rules []int
	for index, entry := range doc.NFTables {
		if rule, ok := entry["rule"].(map[string]any); ok && rule["chain"] == "ingress_frontline" {
			rules = append(rules, index)
		}
	}
	if len(rules) != 16 {
		t.Fatal("unexpected generated ingress profile")
	}
	read := func(candidate mutableNFTVerificationDocument, want string) {
		t.Helper()
		f.output[enforcementIngress] = string(marshalMutableNFTVerificationFixture(t, candidate))
		if want == "unknown" {
			f.check(t.Context(), 0, "unknown", "unknown")
			return
		}
		f.check(t.Context(), 7, "matched", want)
	}
	read(doc, "matched")
	// Each of the intervening checks and both log/drop pairs is required.
	for _, index := range rules[8:] {
		next := doc
		next.NFTables = slices.Delete(slices.Clone(doc.NFTables), index, index+1)
		read(next, "mismatch")
	}
	next := doc
	next.NFTables = slices.Clone(doc.NFTables)
	a, b := rules[12], rules[14]
	next.NFTables[a], next.NFTables[b] = next.NFTables[b], next.NFTables[a]
	read(next, "mismatch")
	for _, name := range []string{"syswarden_blacklist", "syswarden_blacklist6", "both"} {
		next.NFTables = slices.DeleteFunc(slices.Clone(doc.NFTables), func(entry map[string]any) bool {
			set, _ := entry["set"].(map[string]any)
			return set["name"] == name || name == "both" && (set["name"] == "syswarden_blacklist" || set["name"] == "syswarden_blacklist6")
		})
		read(next, "unknown")
	}
	for _, entry := range doc.NFTables {
		if set, ok := entry["set"].(map[string]any); ok && set["name"] == "syswarden_blacklist6" {
			set["auto-merge"] = false
			read(doc, "mismatch")
			set["auto-merge"] = true
		}
	}
	read(doc, "matched")
}

func TestEnforcementLocalExceptionPairs(t *testing.T) {
	fixture := fixtureNFTCurrentFiles(t)[0]
	for _, path := range []struct {
		command, wantInput, wantIngress string
		wire                            []byte
	}{
		{enforcementInput, "mismatch", "matched", fixture.InetJSON},
		{enforcementIngress, "matched", "mismatch", fixture.NetdevJSON},
	} {
		for _, name := range []string{"syswarden_whitelist", "syswarden_whitelist6", "syswarden_whitelist_ports", "syswarden_whitelist_ports6"} {
			for _, fault := range []string{"type", "flags", "extra", "removed rule", "removed family"} {
				t.Run(path.command+"/"+name+"/"+fault, func(t *testing.T) {
					f := newEnforcementFixture(t)
					var doc mutableNFTVerificationDocument
					if err := json.Unmarshal(path.wire, &doc); err != nil {
						t.Fatal(err)
					}
					for _, entry := range doc.NFTables {
						if set, ok := entry["set"].(map[string]any); ok {
							delete(set, "elem")
						}
						if table, ok := entry["table"].(map[string]any); ok {
							table["handle"] = 1
							if path.command == enforcementInput {
								table["handle"] = 2
							}
						}
					}
					check := func(input, ingress string) {
						t.Helper()
						f.output[path.command] = string(marshalMutableNFTVerificationFixture(t, doc))
						f.check(t.Context(), 7, input, ingress)
					}
					check("matched", "matched")
					doc.NFTables = slices.DeleteFunc(doc.NFTables, func(entry map[string]any) bool {
						set, _ := entry["set"].(map[string]any)
						if set["name"] == name {
							switch fault {
							case "type":
								set["type"] = "inet_service"
							case "flags":
								set["flags"] = []any{"timeout"}
							case "extra":
								set["other"] = true
							case "removed family":
								return true
							}
						}
						rule, _ := entry["rule"].(map[string]any)
						expr, _ := rule["expr"].([]any)
						if len(expr) != 2 || fault != "removed rule" && fault != "removed family" {
							return false
						}
						match, _ := expr[0].(map[string]any)["match"].(map[string]any)
						return match["right"] == "@"+name
					})
					check(path.wantInput, path.wantIngress)
				})
			}
		}
	}
}

func withEnforcementControlPlane(t *testing.T, raw, family string) string {
	t.Helper()
	table, base, err := ipv6ControlPlaneTarget(family)
	if err != nil {
		t.Fatal(err)
	}
	var doc mutableNFTVerificationDocument
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatal(err)
	}
	first := slices.IndexFunc(doc.NFTables, func(entry map[string]any) bool {
		rule, _ := entry["rule"].(map[string]any)
		return rule["chain"] == base
	})
	if first < 0 {
		t.Fatal("fixture lacks base chain rules")
	}
	extra := []map[string]any{{"chain": map[string]any{"family": family, "table": table, "name": ipv6ControlPlaneChain, "handle": 10000}}}
	addRule := func(chain string, expr []any) {
		extra = append(extra, map[string]any{"rule": map[string]any{"family": family, "table": table, "chain": chain, "handle": 10000 + len(extra), "expr": expr}})
	}
	for _, expr := range ipv6ControlPlaneExpressions(family) {
		addRule(ipv6ControlPlaneChain, expr)
	}
	addRule(base, []any{map[string]any{"jump": map[string]any{"target": ipv6ControlPlaneChain}}})
	doc.NFTables = slices.Insert(doc.NFTables, first, extra...)
	return string(marshalMutableNFTVerificationFixture(t, doc))
}

func TestEnforcementTableHandlesAreUniqueWithinFamily(t *testing.T) {
	f := newEnforcementFixture(t)
	f.output[enforcementList] = enforcementDocument(enforcementInputID, enforcementIngressID, `{"table":{"family":"inet","name":"other","handle":2}}`)
	f.check(t.Context(), 0, "unknown", "unknown")
	if !slices.Equal(f.commands, []string{enforcementList}) {
		t.Fatal("ambiguous table inventory allowed a scoped read")
	}
	f.output[enforcementList] = enforcementDocument(enforcementInputID, enforcementIngressID, `{"table":{"family":"netdev","name":"other","handle":2}}`)
	f.check(t.Context(), 7, "matched", "matched")
}

func TestEnforcementRequiresDualStackTopology(t *testing.T) {
	for _, tc := range []struct{ name, command, from, to, want string }{
		{"list only", enforcementInput, `"policy":"drop"`, `"policy":"accept"`, "matched"},
		{"multiple devices", enforcementIngress, `"dev":"sw0"`, `"dev":["sw0","sw1"]`, "matched"},
		{"no device", enforcementIngress, `,"dev":"sw0"`, "", "mismatch"},
		{"unsafe device", enforcementIngress, `"sw0"`, `"sw/0"`, "mismatch"},
		{"duplicate device", enforcementIngress, `"sw0"`, `["sw0","sw0"]`, "mismatch"},
		{"wrong ingress policy", enforcementIngress, `"accept"`, `"drop"`, "mismatch"},
		{"wrong priority", enforcementInput, "-10", "-9", "mismatch"},
		{"wrong type", enforcementInput, `"filter"`, `"route"`, "mismatch"},
		{"wrong hook", enforcementInput, `"input"`, `"forward"`, "mismatch"},
		{"dormant", enforcementInput, `"name":"syswarden"`, `"name":"syswarden","flags":["dormant"]`, "mismatch"},
		{"wrong set", enforcementIngress, "ipv6_addr", "ipv4_addr", "mismatch"},
		{"missing timeout", enforcementInput, `,"timeout"`, "", "mismatch"},
		{"missing v6", enforcementInput, `"name":"banned_ips6"`, `"name":"other"`, "mismatch"},
		{"wrong source", enforcementIngress, "saddr", "daddr", "mismatch"},
		{"wrong operator", enforcementInput, "==", "!=", "mismatch"},
		{"wrong family", enforcementInput, `"protocol":"ip6"`, `"protocol":"ip"`, "mismatch"},
		{"wrong operand", enforcementIngress, "@banned_ips6", "@banned_ips", "mismatch"},
		{"wrong verdict", enforcementInput, `"drop":null`, `"accept":null`, "mismatch"},
		{"conditional", enforcementIngress, `{"drop":null}`, `{"limit":{"rate":2}},{"drop":null}`, "mismatch"},
		{"earlier verdict", enforcementInput, `"expr":[`, `"expr":[{"accept":null},`, "mismatch"},
		{"counter absent", enforcementInput, `{"counter":{"packets":1,"bytes":42}},`, "", "mismatch"},
		{"malformed counter", enforcementInput, `"packets":1`, `"packets":-1`, "unknown"},
		{"duplicate key", enforcementInput, `"hook":"input"`, `"hook":"input","hook":"input"`, "unknown"},
		{"duplicate handle", enforcementIngress, `"handle":5`, `"handle":4`, "unknown"},
		{"duplicate declaration", enforcementIngress, `"name":"banned_ips6"`, `"name":"banned_ips"`, "unknown"},
		{"different table identity", enforcementInput, `"handle":2`, `"handle":77`, "unknown"},
		{"unexpected elements", enforcementIngress, `"type":"ipv4_addr"`, `"type":"ipv4_addr","elem":[]`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEnforcementFixture(t)
			original := f.output[tc.command]
			f.output[tc.command] = strings.Replace(original, tc.from, tc.to, 1)
			if f.output[tc.command] == original {
				t.Fatal("fixture did not change")
			}
			switch {
			case tc.want == "unknown":
				f.check(t.Context(), 0, "unknown", "unknown")
			case tc.command == enforcementInput:
				f.check(t.Context(), 7, tc.want, "matched")
			default:
				f.check(t.Context(), 7, "matched", tc.want)
			}
		})
	}
}

func TestEnforcementReaderIdentity(t *testing.T) {
	for _, command := range []string{enforcementList, enforcementInput, enforcementIngress} {
		f := newEnforcementFixture(t)
		original := f.output[command]
		f.check(t.Context(), 7, "matched", "matched")
		for _, field := range []string{"release_name", "version"} {
			f.output[command] = strings.Replace(original, `"`+field+`":"`, `"`+field+`":"changed-`, 1)
			if f.output[command] == original {
				t.Fatal("missing reader metadata")
			}
			f.check(t.Context(), 0, "unknown", "unknown")
		}
		f.output[command] = original
		f.check(t.Context(), 7, "matched", "matched")
	}
}

func TestEnforcementRejectsIncompleteObservation(t *testing.T) {
	for _, command := range []string{enforcementList, enforcementInput, enforcementIngress} {
		f := newEnforcementFixture(t)
		f.fail = command
		f.check(t.Context(), 0, "unknown", "unknown")
		f.fail = ""
		for _, raw := range []string{"", `{"nftables":[]}`, `{"nftables":[`, enforcementDocument() + " extra", string([]byte{0xff}), strings.Repeat("x", enforcementReadLimit+1)} {
			f.output[command] = raw
			f.check(t.Context(), 0, "unknown", "unknown")
		}
	}
	f := newEnforcementFixture(t)
	for _, failed := range []int{1, 2} {
		f.failWitness = failed
		f.check(t.Context(), 0, "unknown", "unknown")
	}
	f.failWitness = 0
	f.output[enforcementList] = enforcementDocument(enforcementInputID, enforcementInputID)
	f.check(t.Context(), 0, "unknown", "unknown")
	f.output[enforcementList] = enforcementDocument()
	f.before.Generation = 0
	f.check(t.Context(), 0, "unknown", "unknown")
	f.before.Generation = 8
	f.check(t.Context(), 0, "unknown", "unknown")
	f.after.Generation = 8
	f.after.Epoch.Inode++
	f.check(t.Context(), 0, "unknown", "unknown")
	f.after = f.before
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.onRead = cancel
	f.check(ctx, 0, "unknown", "unknown")
	f.check(ctx, 0, "unknown", "unknown")
	if len(f.commands) != 0 {
		t.Fatal("read after cancellation")
	}
	ctx, expire := context.WithTimeout(t.Context(), time.Millisecond)
	defer expire()
	f.onRead = func() { <-ctx.Done() }
	f.check(ctx, 0, "unknown", "unknown")
}

func TestEnforcementReadOnlyLock(t *testing.T) {
	f := newEnforcementFixture(t)
	ctx := t.Context()
	file, err := os.Open(f.lock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, 0, "unknown", "unknown")
	if len(f.commands) != 0 {
		t.Fatal("read during writer lock")
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, 7, "matched", "matched")
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	before, err := file.Stat()
	if err != nil {
		t.Fatal(err)
	}
	f.onRead = func() {
		if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatal("reader did not exclude a writer", err)
		}
	}
	f.check(ctx, 7, "matched", "matched")
	after, err := os.Lstat(f.lock)
	if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("lock metadata changed")
	}
	data, err := os.ReadFile(f.lock)
	if err != nil || !bytes.Equal(data, []byte("unchanged")) {
		t.Fatal("lock contents changed")
	}
	if err := os.Chmod(f.lock, 0400); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, 0, "unknown", "unknown")
	if info, err := file.Stat(); err != nil || info.Mode() != 0400 {
		t.Fatal("unexpected lock permissions were changed")
	}
	if err := os.Chmod(f.lock, 0600); err != nil {
		t.Fatal(err)
	}
	f.onRead = func() {
		if err := os.Rename(f.lock, f.lock+".prior"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.lock, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	f.check(ctx, 0, "unknown", "unknown")
	if err := os.Link(f.lock, f.lock+".alias"); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, 0, "unknown", "unknown")
	f.lock += ".missing"
	f.check(ctx, 0, "unknown", "unknown")
	if _, err := os.Lstat(f.lock); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing runtime lock was created")
	}
	if err := os.Symlink(file.Name()+".prior", f.lock); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, 0, "unknown", "unknown")
}

func TestEnforcementPersistentInputPair(t *testing.T) {
	const (
		set4  = `{"set":{"family":"inet","table":"syswarden","name":"syswarden_blacklist","handle":6,"type":"ipv4_addr","flags":["interval"],"auto-merge":true}}`
		set6  = `{"set":{"family":"inet","table":"syswarden","name":"syswarden_blacklist6","handle":7,"type":"ipv6_addr","flags":["interval"],"auto-merge":true}}`
		drop4 = `{"rule":{"family":"inet","table":"syswarden","chain":"stateful_protect","handle":8,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@syswarden_blacklist"}},{"counter":{"packets":1,"bytes":42}},{"drop":null}]}}`
		drop6 = `{"rule":{"family":"inet","table":"syswarden","chain":"stateful_protect","handle":9,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@syswarden_blacklist6"}},{"counter":{"packets":2,"bytes":84}},{"drop":null}]}}`
	)
	for _, policy := range []string{"accept", "drop"} {
		t.Run(policy, func(t *testing.T) {
			f := newEnforcementFixture(t)
			old := strings.Replace(f.output[enforcementInput], `"policy":"drop"`, `"policy":"`+policy+`"`, 1)
			base := strings.TrimSuffix(old, "]}")
			read := func(want string, entries ...string) {
				t.Helper()
				f.output[enforcementInput] = base + "," + strings.Join(entries, ",") + "]}"
				if want == "unknown" {
					f.check(t.Context(), 0, "unknown", "unknown")
					return
				}
				f.check(t.Context(), 7, want, "matched")
			}
			read("matched", set4, set6, drop4, drop6)
			read("mismatch", set4, set6, drop4)
			read("mismatch", set4, set6, drop6)
			read("mismatch", set4, drop4)
			read("mismatch", set6, drop6)
			read("mismatch", set4, set6, drop6, drop4)
			read("mismatch", set4, set6, strings.Replace(drop4, "saddr", "daddr", 1), drop6)
			read("mismatch", set4, set6, drop4, strings.Replace(drop6, "drop", "accept", 1))
			read("mismatch", set4, strings.Replace(set6, "true", "false", 1), drop4, drop6)
			read("mismatch", set4, set6, drop4, drop6, strings.Replace(drop6, `"handle":9`, `"handle":10`, 1))
			read("unknown", set4, drop4, drop6)
			read("matched", set4, set6, drop4, drop6)
			f.output[enforcementInput] = old
			f.check(t.Context(), 7, "matched", "matched")
		})
	}
}

func TestEnforcementRequiresUniqueDrops(t *testing.T) {
	f := newEnforcementFixture(t)
	var doc mutableNFTVerificationDocument
	if err := json.Unmarshal([]byte(f.output[enforcementInput]), &doc); err != nil {
		t.Fatal(err)
	}
	for _, index := range nftRuleIndices(t, doc, "stateful_protect") {
		extra := doc.NFTables[index]["rule"].(map[string]any)["expr"].([]any)
		repeated := map[string]any{"rule": map[string]any{"family": "inet", "table": "syswarden", "chain": "stateful_protect", "handle": 21, "expr": extra}}
		candidate := mutableNFTVerificationDocument{NFTables: append(slices.Clone(doc.NFTables), repeated)}
		raw := string(marshalMutableNFTVerificationFixture(t, candidate))
		f.output[enforcementInput] = raw
		f.check(t.Context(), 7, "mismatch", "matched")
		last := strings.LastIndex(raw, "@banned_ips")
		if last < 0 {
			t.Fatal("fixture lacks a repeated ban reference")
		}
		f.output[enforcementInput] = raw[:last] + strings.Replace(raw[last:], "@banned_ips", "@banned_ips_custom", 1)
		f.check(t.Context(), 7, "mismatch", "matched")
	}
}

func TestEnforcementTerseLegacyDeviceBinding(t *testing.T) {
	f := newEnforcementFixture(t)
	f.output[enforcementList] = strings.Replace(enforcementDocument(enforcementIngressID), "1.1.6", "1.0.9", 1)
	f.output[enforcementIngress] = strings.NewReplacer("1.1.6", "1.0.9", `,"dev":"sw0"`, "").Replace(f.output[enforcementIngress])
	const textCommand = "-ta list table netdev syswarden_hw_drop"
	f.output[textCommand] = "table netdev syswarden_hw_drop { # handle 1\n" +
		"\tset banned_ips { # handle 1\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n\t}\n\n" +
		"\tset banned_ips6 { # handle 2\n\t\ttype ipv6_addr\n\t\tflags interval,timeout\n\t}\n\n" +
		"\tchain ingress_frontline { # handle 3\n\t\ttype filter hook ingress device \"sw0\" priority -500; policy accept;\n" +
		"\t\tip saddr @banned_ips drop # handle 4\n\t\tip6 saddr @banned_ips6 drop # handle 5\n\t}\n}\n"
	f.check(t.Context(), 7, "missing", "matched")
	f.output[textCommand] = strings.Replace(f.output[textCommand], "handle 3", "handle 33", 1)
	f.check(t.Context(), 0, "unknown", "unknown")
}
