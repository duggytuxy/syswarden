package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAlertHistoryExactTextAcrossLayouts(t *testing.T) {
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-alert-history.json")
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.TrimSuffix(data, []byte{'\n'})
	var a alertFrame
	if err := json.Unmarshal(raw, &a); err != nil {
		t.Fatal(err)
	}
	f := example(t)
	f.At = a.At
	r := &f.Rows[0]
	r.Cluster, r.Node, r.Epoch = a.Cluster, a.Node, a.Epoch
	r.Reachability, r.Report, r.Reason = "unknown", "unavailable", "missing_report"
	r.Collected, r.Until = 0, 0
	var v View
	update(t, &v, f)
	now := time.Unix(f.At, 0)
	v.Key("enter")
	if err := v.AttachAlert(raw, sha256.Sum256(raw), now); err != nil {
		t.Fatal(err)
	}
	v.Key("a")
	for _, dims := range [][2]int{{80, 24}, {120, 40}, {180, 60}, {80, 24}} {
		screen := v.Render(dims[0], dims[1], now)
		if !strings.Contains(screen, strings.Join(a.Lines, "\n")) || !strings.Contains(screen, "Report: unavailable | Link: unknown") ||
			!strings.Contains(screen, "Current enforcement: unverified") {
			t.Fatal("historical detail changed current reachability or explanation")
		}
	}
	v.Key("esc")
	if strings.Contains(v.Render(80, 24, now), a.Lines[0]) {
		t.Fatal("alert survived detail exit")
	}
}
