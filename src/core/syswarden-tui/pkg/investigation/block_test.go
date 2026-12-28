package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func blockExample(t *testing.T) (frame, blockFrame) {
	t.Helper()
	var f frame
	var b blockFrame
	data, err := os.ReadFile("../../../../../testdata/contracts/v5-block-investigation.json")
	if err != nil || json.Unmarshal(data, &f) != nil {
		t.Fatal("shared investigation", err)
	}
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-detail.json")
	if err != nil || json.Unmarshal(raw, &b) != nil {
		t.Fatal("shared detail", err)
	}
	for _, sample := range []struct {
		value any
		data  []byte
	}{{f, data}, {b, raw}} {
		enc, err := json.Marshal(sample.value)
		if err != nil || !bytes.Equal(append(enc, '\n'), sample.data) {
			t.Fatal("shared encoding changed")
		}
	}
	return f, b
}

func attachBlock(t *testing.T, v *View, b blockFrame, now time.Time) error {
	t.Helper()
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return v.AttachBlock(raw, sha256.Sum256(raw), now)
}

func TestBlockDetailSelectionAndExpiry(t *testing.T) {
	f, b := blockExample(t)
	now := time.Unix(b.At, 0)
	for _, key := range []string{"p", "esc", "invalidate", "replace", "deadline", "backward"} {
		var v View
		update(t, &v, f)
		v.Key("enter")
		if err := attachBlock(t, &v, b, now); err != nil {
			t.Fatal(err)
		}
		v.Key("b")
		screen := v.Render(80, 24, now)
		for _, s := range []string{b.Address, b.Reason, b.Observed, b.Expires, "Selected control only: effective", "Recorded outcome: verified", "Current enforcement: unverified"} {
			if !strings.Contains(screen, s) {
				t.Fatal("missing", s)
			}
		}
		switch key {
		case "invalidate":
			v.Invalidate()
		case "replace":
			next := f
			next.Revision++
			next.At = b.At
			update(t, &v, next)
		case "deadline":
			v.Render(23, 8, time.Unix(b.Until, 0))
		case "backward":
			v.Render(80, 24, now.Add(-time.Second))
		default:
			v.Key(key)
		}
		v.Key("b")
		if v.block != (blockFrame{}) || v.showBlock || strings.Contains(v.Render(80, 24, now), b.Address) {
			t.Fatal("retained detail after", key)
		}
	}
}

func TestBlockDetailRejectsOtherHistoryAndWireChanges(t *testing.T) {
	f, b := blockExample(t)
	now := time.Unix(b.At, 0)
	var v View
	update(t, &v, f)
	v.Key("enter")
	for _, change := range []func(*blockFrame){
		func(x *blockFrame) { x.Investigation = x.Scope }, func(x *blockFrame) { x.Scope = x.Investigation },
		func(x *blockFrame) { x.Node = "other" }, func(x *blockFrame) { x.Epoch = "other" }, func(x *blockFrame) { x.Cluster = "other" },
		func(x *blockFrame) { x.Action = "other" }, func(x *blockFrame) { x.Attempt = "other" }, func(x *blockFrame) { x.History = "failed" },
		func(x *blockFrame) { x.Revision++ }, func(x *blockFrame) { x.At++ }, func(x *blockFrame) { x.Until = x.At },
		func(x *blockFrame) { x.State = "absent" }, func(x *blockFrame) { x.Expires = x.Observed }, func(x *blockFrame) { x.Observed = x.Expires },
		func(x *blockFrame) { x.Layer = "L8" }, func(x *blockFrame) { x.Reason = "bad\nline" }, func(x *blockFrame) { x.Address = "::ffff:192.0.2.10" },
	} {
		if err := attachBlock(t, &v, b, now); err != nil {
			t.Fatal(err)
		}
		v.Key("b")
		alt := b
		change(&alt)
		if attachBlock(t, &v, alt, now) == nil || v.block != (blockFrame{}) || v.showBlock {
			t.Fatal("retained untrusted detail")
		}
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, malformed := range [][]byte{append(bytes.Clone(raw), ' '), bytes.Replace(raw, []byte("{"), []byte(`{"Layer":"L3",`), 1), bytes.Repeat([]byte("X"), 2049)} {
		if v.AttachBlock(malformed, sha256.Sum256(malformed), now) == nil {
			t.Fatal("noncanonical detail accepted")
		}
	}
	if v.AttachBlock(raw, [32]byte{}, now) == nil {
		t.Fatal("missing digest")
	}
}

func TestBlockDetailLimitsNodeLifetimeAndWidth(t *testing.T) {
	f, b := blockExample(t)
	now := time.Unix(b.At, 0)
	for _, reachable := range []bool{false, true} {
		var v View
		r := &f.Rows[0]
		r.Until = b.At + 2
		if !reachable {
			r.Clock = "unknown"
		} else {
			r.Clock = "synchronized"
		}
		r.Cluster, r.Node, r.Epoch = strings.Repeat("x", 128), strings.Repeat("y", 128), strings.Repeat("z", 128)
		b.Cluster, b.Node, b.Epoch = r.Cluster, r.Node, r.Epoch
		b.State, b.Expires, b.Reason = "absent", "", strings.Repeat("r", 128)
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		b.Investigation = hex.EncodeToString(digest[:])
		update(t, &v, f)
		v.Key("enter")
		err = attachBlock(t, &v, b, now)
		if !reachable {
			if err == nil {
				t.Fatal("untrusted clock")
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		v.Key("b")
		s := v.Render(80, 24, now)
		if !strings.Contains(s, "Selected control only: absent") || !strings.Contains(s, "Control expiry: not applicable") || len(strings.Split(s, "\n")) > 24 {
			t.Fatal(s)
		}
		for _, line := range strings.Split(s, "\n") {
			if len(line) > 80 {
				t.Fatal(line)
			}
		}
		if s := v.Render(80, 24, time.Unix(r.Until, 0)); strings.Contains(s, b.Address) || v.block != (blockFrame{}) {
			t.Fatal("expired peer still visible")
		}
	}
}

func TestBlockDetailSeparatesNodeReviewAndObservationAges(t *testing.T) {
	f, b := blockExample(t)
	b.Observed = time.Unix(b.At, -500_000_000).UTC().Format(time.RFC3339Nano)
	var v View
	update(t, &v, f)
	v.Key("enter")
	now := time.Unix(b.At, 0)
	if err := attachBlock(t, &v, b, now); err != nil {
		t.Fatal(err)
	}
	v.Key("b")
	for _, step := range []struct {
		elapsed                time.Duration
		node, review, observed string
	}{
		{0, "8s", "0s", "under 1s"},
		{time.Second - time.Nanosecond, "8s", "0s", "1s"},
		{time.Second, "9s", "1s", "1s"},
		{30*time.Second - time.Nanosecond, "37s", "29s", "30s"},
	} {
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
			screen := v.Render(size[0], size[1], now.Add(step.elapsed))
			for _, label := range []string{"Node report age: " + step.node, "Review snapshot age: " + step.review,
				"Age at draw: " + step.observed, "Current enforcement: unverified", "b Block"} {
				if !strings.Contains(screen, label) {
					t.Fatal("missing", label, screen)
				}
			}
		}
	}
	expired := v.Render(80, 24, time.Unix(b.Until, 0))
	for _, label := range []string{"Node report age:", "Review snapshot age:", "Age at draw:", b.Address} {
		if strings.Contains(expired, label) {
			t.Fatal("retained expired review", label)
		}
	}
}

func TestBlockDetailCannotOutliveObservation(t *testing.T) {
	f, b := blockExample(t)
	now := time.Unix(b.At, 0)
	for _, state := range []string{"effective", "absent"} {
		var v View
		update(t, &v, f)
		v.Key("enter")
		b.State = state
		if state == "absent" {
			b.Expires = ""
		}
		boundary := time.Unix(b.Until, 0).UTC().Add(-24 * time.Hour)
		b.Observed = boundary.Format(time.RFC3339)
		if err := attachBlock(t, &v, b, now); err != nil {
			t.Fatal(state, err)
		}
		b.Observed = boundary.Add(-time.Nanosecond).Format(time.RFC3339Nano)
		if attachBlock(t, &v, b, now) == nil || v.block != (blockFrame{}) {
			t.Fatal("retained stale observation", state)
		}
	}
}

func TestBlockDetailMeasuresOnlyTheRemainingReview(t *testing.T) {
	f, b := blockExample(t)
	start := time.Unix(b.At, 500_000_000).UTC()
	b.Observed = start.Add(-12 * time.Second).Format(time.RFC3339Nano)
	b.Until = b.At + 3
	b.Expires = ""
	var v View
	update(t, &v, f)
	v.Key("enter")
	if err := attachBlock(t, &v, b, start); err != nil {
		t.Fatal(err)
	}
	v.Key("b")
	for _, step := range []struct {
		at        time.Time
		age, left string
	}{
		{start, "12s", "2s"},
		{time.Unix(b.Until, -1), "14s", "under 1s"},
	} {
		screen := v.Render(80, 24, step.at)
		for _, label := range []string{"Age at draw: " + step.age, "Left at draw: " + step.left,
			"Control expiry: no expiry", "Current enforcement: unverified", "b Block"} {
			if !strings.Contains(screen, label) {
				t.Fatal(label, screen)
			}
		}
	}
	// A clock reversal on a narrow draw must discard the disclosure even
	// when the truncated seconds are unchanged.
	v.Render(40, 10, time.Unix(b.Until, -2))
	screen := v.Render(80, 24, time.Unix(b.Until, -1))
	if v.block != (blockFrame{}) || strings.Contains(screen, b.Address) || strings.Contains(screen, "Left at draw") {
		t.Fatal("rolled back review still shown")
	}
}

func TestBlockDetailSeparatesReportedExpiryFromReview(t *testing.T) {
	f, b := blockExample(t)
	start := time.Unix(b.At, 0).UTC()
	b.Until = b.At + 3
	for _, spec := range []struct {
		state, expiry, want string
	}{
		{"effective", b.Expires, "1m40s"},
		{"effective", time.Unix(b.Until, 0).UTC().Format(time.RFC3339), "3s"},
		{"effective", "9999-12-31T23:59:59.999999999Z", "over 24h"},
		{"effective", "", ""},
		{"absent", "", ""},
	} {
		var v View
		update(t, &v, f)
		v.Key("enter")
		b.State, b.Expires = spec.state, spec.expiry
		if err := attachBlock(t, &v, b, start); err != nil {
			t.Fatal(err)
		}
		v.Key("b")
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
			screen := v.Render(size[0], size[1], start)
			if strings.Contains(screen, "Time to expiry:") != (spec.want != "") ||
				spec.want != "" && !strings.Contains(screen, spec.expiry+" | Time to expiry: "+spec.want) ||
				!strings.Contains(screen, "Left at draw: 3s") || !strings.Contains(screen, "Current enforcement: unverified") {
				t.Fatal(screen)
			}
			for line := range strings.SplitSeq(screen, "\n") {
				if len(line) > size[0] {
					t.Fatal("overflow", line)
				}
			}
		}
		if spec.want == "3s" && !strings.Contains(v.Render(80, 24, time.Unix(b.Until, -1)), "Time to expiry: under 1s") {
			t.Fatal("lost the final fraction of a second")
		}
		if strings.Contains(v.Render(80, 24, time.Unix(b.Until, 0)), b.Address) {
			t.Fatal("block lifetime extended the review")
		}
	}
}

func TestBlockDetailRequiresPostExpiryObservation(t *testing.T) {
	f, b := blockExample(t)
	start := time.Unix(b.At, 0).UTC()
	f.Rows[0].History, b.History = "expired", "expired"
	for _, bound := range []int64{0, f.At + 1, f.At} {
		f.Rows[0].EffectUntil = bound
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(raw)
		b.Investigation = hex.EncodeToString(digest[:])
		var v View
		update(t, &v, f)
		v.Key("enter")
		for _, delta := range []int64{-1, 0} {
			b.Observed = time.Unix(f.At, delta).UTC().Format(time.RFC3339Nano)
			err := attachBlock(t, &v, b, start)
			if bound == f.At && delta == 0 {
				v.Key("b")
				if err != nil || !strings.Contains(v.Render(80, 24, start), "Selected control only: effective") {
					t.Fatal("lost an independent observation after expiry", err)
				}
			} else if err == nil || v.block != (blockFrame{}) {
				t.Fatal("accepted impossible expiry history")
			}
		}
	}
}

func TestBlockDetailSeparatesAttemptAndControlDeadlines(t *testing.T) {
	f, sample := blockExample(t)
	now := time.Unix(sample.At, 0).UTC()
	deadline := now.Add(2 * time.Second)
	f.Rows[0].EffectUntil = deadline.Unix()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	sample.Investigation = hex.EncodeToString(digest[:])
	for _, state := range []string{"effective", "absent"} {
		var v View
		update(t, &v, f)
		v.Key("enter")
		b := sample
		b.State = state
		if state == "absent" {
			b.Expires = ""
		}
		if attachBlock(t, &v, b, now) != ErrFrame {
			t.Fatal("accepted a measurement spanning the attempt deadline")
		}
		b.Until = deadline.Unix()
		if err := attachBlock(t, &v, b, now); err != nil {
			t.Fatal(err)
		}
		v.Key("b")
		if screen := v.Render(80, 24, deadline.Add(-time.Nanosecond)); !strings.Contains(screen, "Attempt deadline: "+deadline.Format(time.RFC3339)) ||
			strings.Contains(screen, "at or after") || !strings.Contains(screen, "Recorded outcome: verified") {
			t.Fatal(screen)
		}
		if screen := v.Render(80, 24, deadline); strings.Contains(screen, b.Address) || v.block != (blockFrame{}) {
			t.Fatal("private detail outlived the deadline")
		}
		b.At, b.Until = deadline.Unix(), sample.Until
		b.Observed = deadline.Add(-time.Nanosecond).Format(time.RFC3339Nano)
		if attachBlock(t, &v, b, deadline) != ErrFrame {
			t.Fatal("accepted a late review of an earlier sample")
		}
		b.Observed = deadline.Format(time.RFC3339)
		if err := attachBlock(t, &v, b, deadline); err != nil {
			t.Fatal(err)
		}
		v.Key("b")
		advice := "Active at or after the attempt deadline. Check ownership"
		if state == "absent" {
			advice = "Absent at or after the attempt deadline. Other owners"
		}
		for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
			screen := v.Render(size[0], size[1], deadline)
			for _, label := range []string{advice, "Recorded outcome: verified", "Current enforcement: unverified", "Selected control only: " + state} {
				if !strings.Contains(screen, label) {
					t.Fatal("missing", label, screen)
				}
			}
			if strings.Count(screen, "\n") >= size[1] {
				t.Fatal("lost footer")
			}
			for line := range strings.SplitSeq(screen, "\n") {
				if len(line) > size[0] {
					t.Fatal("overflow", line)
				}
			}
		}
	}
}

func TestBlockDetailShowsRecordedOutcomeTime(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-timing.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	var p blockPage
	var f frame
	var b blockFrame
	if json.Unmarshal(raw, &p) != nil || json.Unmarshal(p.Investigation, &f) != nil || json.Unmarshal(p.Detail, &b) != nil {
		t.Fatal("shared timing fixture")
	}
	now := time.Unix(b.At, 0).UTC()
	pin := sha256.Sum256(p.Detail)
	text, err := BlockPageText(raw, sha256.Sum256(raw), f.Scope, hex.EncodeToString(pin[:]), f.Revision, now)
	if err != nil || !strings.Contains(text, "Recorded: 2026-01-01T00:00:03Z | Outcome to observation: 5s") {
		t.Fatal("paired review omitted the recorded time", err)
	}
	// Exercise the longest identity fields, a fractional timestamp and
	// the smallest supported view together.
	r := &f.Rows[0]
	r.Cluster, r.Node, r.Epoch = strings.Repeat("x", 128), strings.Repeat("y", 128), strings.Repeat("z", 128)
	b.Cluster, b.Node, b.Epoch, b.Reason = r.Cluster, r.Node, r.Epoch, strings.Repeat("r", 128)
	data, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	parent := sha256.Sum256(data)
	b.Investigation = hex.EncodeToString(parent[:])
	b.RecordedAt = "2026-01-01T00:00:07.999999999Z"
	var v View
	update(t, &v, f)
	v.Key("enter")
	if err := attachBlock(t, &v, b, now); err != nil {
		t.Fatal(err)
	}
	v.Key("b")
	for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
		screen := v.Render(size[0], size[1], now)
		if strings.Count(screen, "\n") >= size[1] {
			t.Fatal("hidden controls", screen)
		}
		for line := range strings.SplitSeq(screen, "\n") {
			if len(line) > size[0] {
				t.Fatal("overflow", line)
			}
		}
		for _, label := range []string{b.RecordedAt, "Outcome to observation: under 1s", "Reported expiry matches", "Current enforcement: unverified", "b Block"} {
			if !strings.Contains(screen, label) {
				t.Fatal("missing", label, screen)
			}
		}
	}
	for _, edit := range []func(*blockFrame){
		func(x *blockFrame) { x.Schema = "syswarden.block-detail.v2" },
		func(x *blockFrame) { x.Schema = "syswarden.block-detail.v4" },
		func(x *blockFrame) { x.RecordedAt = "" },
		func(x *blockFrame) { x.RecordedAt = "2026-01-01T00:00:07.0Z" },
		func(x *blockFrame) { x.RecordedAt = "2026-01-01T00:00:08.000000001Z" },
		func(x *blockFrame) {
			x.Observed = now.Format(time.RFC3339)
			x.RecordedAt = time.Unix(f.At, 1).UTC().Format(time.RFC3339Nano)
		},
		func(x *blockFrame) { x.ExpiryRelation = "earlier" },
	} {
		if err := attachBlock(t, &v, b, now); err != nil {
			t.Fatal(err)
		}
		v.Key("b")
		changed := b
		edit(&changed)
		if attachBlock(t, &v, changed, now) != ErrFrame || v.block != (blockFrame{}) || v.showBlock {
			t.Fatal("retained a disputed timeline")
		}
	}
}

func TestBlockDetailDisplaysOnlyConsistentExpiryComparisons(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-comparison.json")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	var p blockPage
	var f frame
	var sample blockFrame
	if json.Unmarshal(raw, &p) != nil || json.Unmarshal(p.Investigation, &f) != nil || json.Unmarshal(p.Detail, &sample) != nil {
		t.Fatal("shared comparison page")
	}
	now := time.Unix(sample.At, 0).UTC()
	pin := sha256.Sum256(p.Detail)
	text, err := BlockPageText(raw, sha256.Sum256(raw), f.Scope, hex.EncodeToString(pin[:]), f.Revision, now)
	if err != nil || !strings.Contains(text, "Reported expiry matches the attempt deadline.") {
		t.Fatal("producer fixture failed", err)
	}
	deadline := time.Unix(sample.AttemptUntil, 0).UTC()
	for _, test := range []struct{ relation, expiry, state, advice string }{
		{"earlier", deadline.Add(-time.Nanosecond).Format(time.RFC3339Nano), "effective", "Reported expiry precedes"},
		{"aligned", sample.Expires, "effective", "Reported expiry matches"},
		{"later", deadline.Add(time.Nanosecond).Format(time.RFC3339Nano), "effective", "Reported expiry follows"},
		{"no_expiry", "", "effective", "No control expiry for this timed attempt."},
		{"absent", "", "absent", "Absence applies only to this owner."},
		{"no_deadline", sample.Expires, "effective", "No attempt deadline supplied for comparison."},
	} {
		var v View
		b := sample
		f.Rows[0].EffectUntil = sample.AttemptUntil
		if test.relation == "no_deadline" {
			f.Rows[0].EffectUntil, b.AttemptUntil = 0, 0
			frame, err := json.Marshal(f)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(frame)
			b.Investigation = hex.EncodeToString(digest[:])
		}
		update(t, &v, f)
		v.Key("enter")
		b.ExpiryRelation, b.Expires, b.State = test.relation, test.expiry, test.state
		for _, invalid := range []string{"version", "legacy", "deadline", "relation", "missing"} {
			if err := attachBlock(t, &v, b, now); err != nil {
				t.Fatal(test.relation, err)
			}
			v.Key("b")
			for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
				screen := v.Render(size[0], size[1], now)
				if !strings.Contains(screen, test.advice) || !strings.Contains(screen, "Current enforcement: unverified") ||
					!strings.Contains(screen, "Recorded outcome: verified") || strings.Count(screen, "\n") >= size[1] {
					t.Fatal(screen)
				}
				for line := range strings.SplitSeq(screen, "\n") {
					if len(line) > size[0] {
						t.Fatal("overflow", line)
					}
				}
			}
			changed := b
			switch invalid {
			case "version":
				changed.Schema = "syswarden.block-detail.v3"
			case "legacy":
				changed.Schema = "syswarden.block-detail.v1"
			case "deadline":
				changed.AttemptUntil++
			case "relation":
				changed.ExpiryRelation = "later"
				if test.relation == "later" {
					changed.ExpiryRelation = "aligned"
				}
			case "missing":
				changed.ExpiryRelation = ""
			}
			if attachBlock(t, &v, changed, now) != ErrFrame || strings.Contains(v.Render(80, 24, now), b.Address) {
				t.Fatal("retained a mismatched comparison", invalid)
			}
		}
	}
}

func TestBlockDetailQuantifiesExpiryDifference(t *testing.T) {
	f, sample := blockExample(t)
	now := time.Unix(sample.At, 0).UTC()
	deadline := time.Unix(f.Rows[0].EffectUntil, 0).UTC()
	for _, version := range []string{"v1", "v2", "v3"} {
		for _, test := range []struct {
			offset         time.Duration
			relation, text string
		}{
			{-time.Nanosecond, "earlier", "precedes the attempt deadline by under 1s"},
			{0, "aligned", "Difference: 0s"},
			{time.Nanosecond, "later", "follows the attempt deadline by under 1s"},
			{time.Minute - time.Nanosecond, "later", "follows the attempt deadline by 59s"},
			{24*time.Hour + time.Nanosecond, "later", "follows the attempt deadline by over 24h"},
		} {
			var v View
			update(t, &v, f)
			v.Key("enter")
			b := sample
			b.Schema = "syswarden.block-detail." + version
			b.Expires = deadline.Add(test.offset).Format(time.RFC3339Nano)
			if version != "v1" {
				b.AttemptUntil, b.ExpiryRelation = deadline.Unix(), test.relation
			}
			if version == "v3" {
				b.RecordedAt = "2026-01-01T00:00:03Z"
			}
			if err := attachBlock(t, &v, b, now); err != nil {
				t.Fatal(err)
			}
			v.Key("b")
			for _, size := range [][2]int{{80, 24}, {120, 40}, {180, 50}} {
				text := v.Render(size[0], size[1], now)
				if strings.Contains(text, test.text) != (version != "v1") ||
					!strings.Contains(text, "Current enforcement: unverified") || !strings.Contains(text, "b Block") ||
					!strings.Contains(text, b.Expires) || strings.Count(text, "\n") >= size[1] {
					t.Fatal("incorrect expiry comparison", version, text)
				}
				for line := range strings.SplitSeq(text, "\n") {
					if len(line) > size[0] {
						t.Fatal("overflow", line)
					}
				}
			}
			if text := v.Render(80, 24, time.Unix(b.Until, 0)); strings.Contains(text, test.text) || strings.Contains(text, b.Address) {
				t.Fatal("comparison outlived review")
			}
		}
	}
}
