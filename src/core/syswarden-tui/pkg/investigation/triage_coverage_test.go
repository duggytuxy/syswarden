package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

const triageFixtureDir = "../../../syswarden-core/alertview/testdata/"

const triageCoverageTable = `Historical coverage by peer | eBPF: reduced coverage | Reporting 1/2
Assessments | Missing 1 | Not requested 0 | Deferred 1
Source           Observed  Degraded  Unavailable  Unknown
Logs                    1         0            0        0
Audit                   0         1            0        0
Notifications           0         0            1        0
Reconciliation          1         0            0        0
Filtering               0         0            0        1

`

func coverageFixture(t *testing.T) triageFrame {
	t.Helper()
	raw, err := os.ReadFile(triageFixtureDir + "triage-coverage.json")
	if err != nil {
		t.Fatal(err)
	}
	var f triageFrame
	if fmt.Sprintf("%x", sha256.Sum256(raw)) != "7de7e11b60cf98079e4b47207b7d8d2f447f2534e681c9218c538aadcd6cd9b2" ||
		json.Unmarshal(raw, &f) != nil || f.Coverage == nil || !bytes.Equal(raw, triageBytes(t, f)) {
		t.Fatal("unexpected core coverage fixture")
	}
	return f
}

func loadCoverage(t *testing.T, v *TriageView, f triageFrame, now time.Time) {
	t.Helper()
	raw := triageBytes(t, f)
	if err := v.ReplaceCoverage(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now); err != nil {
		t.Fatal(err)
	}
}

func checkCoverageLayout(t *testing.T, v *TriageView, now time.Time, want ...string) {
	t.Helper()
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 60}} {
		lines := v.Lines(size[0], size[1], now)
		if len(lines) > size[1] {
			t.Fatal("height", size)
		}
		for _, line := range lines {
			if len(line) > size[0] || strings.ContainsAny(line, "\x1b\r\n\t") {
				t.Fatal("line", size, line)
			}
		}
		screen := strings.Join(lines, "\n")
		for _, s := range want {
			if !strings.Contains(screen, s) {
				t.Fatal("missing", size, s)
			}
		}
	}
}

func TestTriageCoverageContract(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	v2 := triageBytes(t, f)
	v1, err := os.ReadFile(triageFixtureDir + "triage.json")
	if err != nil {
		t.Fatal(err)
	}
	legacy := f
	legacy.Schema, legacy.Coverage = triageSchemaV1, nil
	if !bytes.Equal(v1, triageBytes(t, legacy)) {
		t.Fatal("v1 encoding changed")
	}

	var v TriageView
	loadCoverage(t, &v, f, now)
	for _, limited := range []bool{false, true} {
		summary := "Events 4/4 | Groups 3/3"
		if limited {
			v.Key("t", now)
			summary = "Events 3/4 | Groups 2/3"
		}
		before, err := TriageText(v1, sha256.Sum256(v1), f.Scope, f.Selection, f.Revision, now, limited)
		if err != nil {
			t.Fatal(err)
		}
		text, err := CoverageTriageText(v2, sha256.Sum256(v2), f.Scope, f.Selection, f.Revision, now, limited)
		if err != nil || !strings.Contains(text, summary) || !strings.Contains(text, triageCoverageTable) ||
			strings.Replace(text, triageCoverageTable, "", 1) != before {
			t.Fatal("coverage changed the expanded event review")
		}
		checkCoverageLayout(t, &v, now, triageCoverageTable, summary, "Current enforcement unknown")
		v.Key("enter", now)
		checkCoverageLayout(t, &v, now, triageCoverageTable, summary, "Received at")
		v.Key("esc", now)
	}

	legacy.Coverage = f.Coverage
	for _, raw := range [][]byte{v2, triageBytes(t, legacy)} {
		if text, err := TriageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now, false); err != ErrTriage || text != "" {
			t.Fatal("v1 exposed coverage")
		}
	}
	if text, err := CoverageTriageText(v1, sha256.Sum256(v1), f.Scope, f.Selection, f.Revision, now, false); err != ErrTriage || text != "" {
		t.Fatal("v2 accepted v1")
	}
}

func TestTriageCoverageMalformed(t *testing.T) {
	golden := coverageFixture(t)
	now := time.Unix(golden.At+1, 0)
	reject := func(t *testing.T, raw []byte) {
		t.Helper()
		text, err := CoverageTriageText(raw, sha256.Sum256(raw), golden.Scope, golden.Selection, golden.Revision, now, true)
		if err != ErrTriage || text != "" {
			t.Fatal("invalid coverage disclosed data")
		}
	}
	for name, change := range map[string]func(*triageFrame){
		"missing coverage": func(f *triageFrame) { f.Coverage = nil },
		"unaccounted gap":  func(f *triageFrame) { f.Gaps++ },
		"too few peers":    func(f *triageFrame) { f.Coverage.Deferred-- },
		"too many peers":   func(f *triageFrame) { f.Coverage.NotRequested++ },
		"negative":         func(f *triageFrame) { f.Coverage.NotRequested, f.Coverage.Deferred = -1, 2 },
		"logs":             func(f *triageFrame) { f.Coverage.Logs.Observed++ },
		"audit":            func(f *triageFrame) { f.Coverage.Audit.Degraded-- },
		"notifications":    func(f *triageFrame) { f.Coverage.Notifications.Unavailable++ },
		"reconciliation":   func(f *triageFrame) { f.Coverage.Reconciliation.Observed-- },
		"filtering":        func(f *triageFrame) { f.Coverage.Filtering.Unknown++ },
		"negative source":  func(f *triageFrame) { f.Coverage.Logs = triageSourceCounts{Observed: 2, Degraded: -1} },
		"overflow": func(f *triageFrame) {
			f.Coverage.Logs = triageSourceCounts{Observed: math.MaxInt, Degraded: math.MaxInt, Unknown: 3}
		},
		"hidden event": func(f *triageFrame) { f.Events[1].Severity = "high\x1b" },
	} {
		t.Run(name, func(t *testing.T) {
			f := golden
			c := *golden.Coverage
			f.Coverage = &c
			f.Events = append(triageEvents(nil), golden.Events...)
			change(&f)
			reject(t, triageBytes(t, f))
		})
	}
	page := string(triageBytes(t, golden))
	for name, replacement := range map[string]string{
		"omitted zero": "",
		"case alias":   `"notrequested":0,`,
		"duplicate":    `"NotRequested":0,"NotRequested":0,`,
		"null":         `"NotRequested":null,`,
		"unknown":      `"NotRequested":0,"Extra":"\u001b[2J",`,
	} {
		t.Run(name, func(t *testing.T) {
			reject(t, []byte(strings.Replace(page, `"NotRequested":0,`, replacement, 1)))
		})
	}
}

func TestTriageCoverageBinding(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	loadCoverage(t, &v, f, now)
	prior := triageBytes(t, f)
	f.Revision++
	pin := sha256.Sum256(triageBytes(t, f))
	f.Coverage.NotRequested, f.Coverage.Deferred = 1, 0
	raw := triageBytes(t, f)
	if v.ReplaceCoverage(raw, pin, f.Scope, f.Selection, f.Revision, now) != ErrTriage || v.Selected(now) != "" || v.page.frame.Coverage != nil {
		t.Fatal("unauthorized coverage change retained a page")
	}
	if v.ReplaceCoverage(prior, sha256.Sum256(prior), f.Scope, f.Selection, f.Revision-1, now) != ErrTriage {
		t.Fatal("replayed a prior coverage grant")
	}
	if text, err := CoverageTriageText(raw, pin, f.Scope, f.Selection, f.Revision, now, false); err != ErrTriage || text != "" {
		t.Fatal("coverage outside the grant")
	}

	loadCoverage(t, &v, f, now)
	expiry := time.Unix(f.Until, 0)
	checkCoverageLayout(t, &v, expiry.Add(-time.Nanosecond), "eBPF: reduced coverage", "Missing 1 | Not requested 1 | Deferred 0")
	v.Lines(1, 1, expiry)
	if v.page.frame.Coverage != nil || v.Selected(now) != "" {
		t.Fatal("expired coverage survived resize or clock rollback")
	}
	if text, err := CoverageTriageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, expiry, false); err != ErrTriage || text != "" {
		t.Fatal("expired coverage returned text")
	}
}

func TestTriageCoverageTransitions(t *testing.T) {
	f := coverageFixture(t)
	now := time.Unix(f.At+1, 0)
	var v TriageView
	f.Events = f.Events[1:2]
	loadCoverage(t, &v, f, now)
	v.Key("enter", now)
	v.Key("t", now)
	checkCoverageLayout(t, &v, now, triageCoverageTable, "Selection hidden", "No matching events on this page.")
	raw := triageBytes(t, f)
	text, err := CoverageTriageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now, true)
	if err != nil || !strings.Contains(text, triageCoverageTable) || !strings.Contains(text, "No matching events on this page.") {
		t.Fatal("filter hid coverage with no matching events")
	}

	f.Revision++
	f.Coverage = &triageCoverage{Missing: f.Peers}
	loadCoverage(t, &v, f, now)
	v.Key("t", now)
	checkCoverageLayout(t, &v, now, "eBPF: unknown | Reporting 0/2", "Missing 2 | Not requested 0 | Deferred 0", "Received at")
	if v.Selected(now) != f.Events[0].EventRef {
		t.Fatal("coverage refresh changed hidden focus")
	}
	raw = triageBytes(t, f)
	text, err = CoverageTriageText(raw, sha256.Sum256(raw), f.Scope, f.Selection, f.Revision, now, false)
	if err != nil || !strings.Contains(text, "eBPF: unknown") || strings.Contains(text, "reduced coverage") {
		t.Fatal("missing reports implied observed eBPF status")
	}

	f.Revision++
	f.Schema, f.Coverage = triageSchemaV1, nil
	loadKeyboardTriage(t, &v, f, now)
	if strings.Contains(strings.Join(v.Lines(80, 24, now), "\n"), "eBPF") {
		t.Fatal("v1 inherited stale coverage")
	}
}

func setFullCoverage(f *triageFrame) {
	f.Schema, f.Peers, f.Gaps = triageSchemaV2, 512, 0
	source := triageSourceCounts{Observed: 128, Degraded: 128, Unavailable: 128, Unknown: 128}
	f.Coverage = &triageCoverage{NotRequested: 256, Deferred: 256, Logs: source, Audit: source, Notifications: source, Reconciliation: source, Filtering: source}
}

func TestTriageCoverageDensePopulation(t *testing.T) {
	for _, grouped := range []bool{false, true} {
		f := keyboardTriage()
		setFullCoverage(&f)
		e := f.Events[0]
		e.Layer, e.Severity, e.Receipt = "not_applicable", "partial/informational", "stale"
		f.Events = nil
		for i := 1; i <= triageMaxEvents; i++ {
			e.EventRef = fmt.Sprintf("%064x", i)
			if !grouped {
				e.Bucket = e.EventRef
			}
			f.Events = append(f.Events, e)
		}
		now := time.Unix(f.At+1, 0)
		var v TriageView
		loadCoverage(t, &v, f, now)
		if grouped {
			v.Key("enter", now)
		}
		for range triageMaxEvents {
			v.Key("down", now)
		}
		checkCoverageLayout(t, &v, now, "> 1024", "Reporting 512/512", "Events 1024/1024", "Not requested 256 | Deferred 256")
		if v.Selected(now) != e.EventRef {
			t.Fatal("lost the final event")
		}
		v.Key("t", now)
		checkCoverageLayout(t, &v, now, "No matching events", "Peers 512", "Not requested 256 | Deferred 256")
	}
}
