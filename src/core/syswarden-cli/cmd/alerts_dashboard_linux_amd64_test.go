package cmd

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syswarden-cli/config"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"
)

func TestDashboardSelectionAcceptsOneVersionedMessage(t *testing.T) {
	for _, test := range []struct {
		input, want string
		reject      bool
	}{
		{"", "", false},
		{"syswarden.alerts.v1 ALL\n", "ALL", false},
		{"syswarden.alerts.v1 KERNEL\n", "KERNEL", false},
		{"syswarden.alerts.v1 WAF\n", "WAF", false},
		{"syswarden.alerts.v2 ALL\n", "", true},
		{"syswarden.alerts.v1 WAF", "", true},
		{"syswarden.alerts.v1 WAF\nsyswarden.alerts.v1 ALL\n", "", true},
		{"syswarden.alerts.v1 ALL\n" + strings.Repeat("x", 400), "", true},
		{"syswarden.alerts.v1 PEER\n", "", true},
	} {
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		if _, err := write.WriteString(test.input); err != nil {
			t.Fatal(err)
		}
		if err := write.Close(); err != nil {
			t.Fatal(err)
		}
		got, err := dashboardSelection(read)
		if got != test.want || (err != nil) != test.reject {
			t.Fatalf("unexpected selection %q, err=%v", got, err)
		}
	}
}

// Exercise the application loop itself with no event data. Source loss
// must remain visible and returning to the dashboard must reap both workers.
func TestDashboardLiveAlertsReturnOnlyFromFeed(t *testing.T) {
	for _, mode := range []string{"back", "interrupt", "cancel", "standalone", "filtered"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			screen := &alertReviewScreen{tcell.NewSimulationScreen("UTF-8"), make(chan string, 16)}
			app := tview.NewApplication().SetScreen(screen)
			screen.SetSize(80, 24)
			stopped := make(chan struct{}, 2)
			kernel := func(ctx context.Context, q *alertUIQueue, _ *alertReview, status *tview.TextView) {
				q.enqueue(true, func() {
					status.SetText(alertTerminalStatus("KERNEL", alertSourceStatus{TerminalError: "withheld"}))
				})
				<-ctx.Done()
				stopped <- struct{}{}
			}
			waf := func(ctx context.Context, _ *alertUIQueue, _ *alertReview, _ *tview.TextView) {
				<-ctx.Done()
				stopped <- struct{}{}
			}
			source := "WAF"
			switch mode {
			case "standalone":
				source = ""
			case "filtered":
				source = "WAF+DETECTED"
			}
			done := make(chan error, 1)
			var back bool
			go func() {
				var err error
				back, err = runAlertsViewer(ctx, app, kernel, waf, nil, source)
				done <- err
			}()
			press := func(k tcell.Key, ch rune) { app.QueueEvent(tcell.NewEventKey(k, ch, tcell.ModNone)) }
			frame := func(want string) string {
				t.Helper()
				deadline := time.NewTimer(3 * time.Second)
				defer deadline.Stop()
				for {
					select {
					case f := <-screen.frames:
						if strings.Contains(f, want) {
							return f
						}
					case <-deadline.C:
						t.Fatalf("missing frame %q", want)
					}
				}
			}
			first := frame("KERNEL SOURCE: ERROR")
			if strings.Contains(first, "withheld") || !strings.Contains(first, "WAF SOURCE: LIVE CONNECTING") ||
				strings.Contains(first, "Esc Dashboard") != (source != "") {
				t.Fatal("source state or navigation mismatch")
			}
			if source == "" {
				if !strings.Contains(first, "No receipts yet") {
					t.Fatal("missing empty feed notice")
				}
				press(tcell.KeyEscape, 0)
			} else if !strings.Contains(first, "Filter WAF") || !strings.Contains(first, "No matching rows") {
				t.Fatal("initial filter not applied")
			}
			if mode == "filtered" {
				if !strings.Contains(first, "WAF+DETECTED") {
					t.Fatal("opening report kind lost")
				}
				press(tcell.KeyRune, '/')
				frame("> WAF detection")
				press(tcell.KeyEscape, 0)
				frame("RCVD UTC")
			}
			press(tcell.KeyRune, '?')
			frame("Keyboard help")
			press(tcell.KeyEscape, 0)
			frame("RCVD UTC")
			switch mode {
			case "back":
				press(tcell.KeyEscape, 0)
			case "cancel":
				cancel()
			default:
				press(tcell.KeyCtrlC, 0)
			}
			select {
			case err := <-done:
				if err != nil || back != (mode == "back") || len(stopped) != 2 {
					t.Fatalf("unexpected return %v %v, stopped=%d", back, err, len(stopped))
				}
			case <-time.After(3 * time.Second):
				t.Fatal("viewer did not stop")
			}
		})
	}
}

func TestAlertKindFilterKeepsSessionAndPendingSeparate(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	v, p := newAlertReview(), newTopologyPanel()
	v.dashboard = true
	key := func(ch rune) { reviewKey(v, tcell.KeyRune, ch) }
	key('r')
	add := func(action string) {
		r, ok := wafTerminalRow("{\"action\":\""+action+"\",\"jail\":\"web\",\"payload\":\"withheld\"}", alertPhaseLive, now)
		if !ok {
			t.Fatal("synthetic event")
		}
		v.receive(r)
	}
	for _, event := range []string{"DETECTED", "SHADOW-ALERT", "DETECTED", "unrecognized"} {
		add(event)
	}
	key('r')
	if v.kind != 0 {
		t.Fatal("unrecognized report became a filter")
	}
	reviewKey(v, tcell.KeyUp, 0)
	key('r')
	checkAlertSelection(t, v, "WAF", 2, 3)
	for range alertReviewLimit + 1 {
		add("SHADOW-ALERT")
	}
	for _, size := range [][2]int{{80, 24}, {120, 40}, {150, 45}} {
		out := drawAlertGuide(t, v, p, now, size[0], size[1])
		for _, want := range []string{"ALL+DETECTED", "Pending 128/128", "Missed 1", "r Kind"} {
			if !strings.Contains(out, want) {
				t.Fatalf("missing %q in %s", want, out)
			}
		}
		if strings.Contains(out, "withheld") || strings.Contains(out, "SHADOW-ALERT") {
			t.Fatal("hidden record or pending arrival shown")
		}
	}
	key('f')
	if v.marker != nil || v.table.GetRowCount() != 1 {
		t.Fatal("kind bypassed source")
	}
	key('r')
	if v.kind != 0 || v.filter != "KERNEL" {
		t.Fatal("empty result trapped a filter")
	}
	key('c')
	checkAlertSelection(t, v, "WAF", 4, 3)
	key('r')
	key('p')
	if v.marker != nil || v.kind == 0 || v.count != 0 || v.missed != 1 || v.retained != alertReviewLimit || v.evicted != 4 {
		t.Fatal("resume lost the filter or changed loss accounting")
	}
	key('c')
	checkAlertSelection(t, v, "WAF", alertReviewLimit, alertReviewLimit+5)
}

func TestDashboardTransitionRechecksOriginalApprovalWithoutRecovery(t *testing.T) {
	oldNative, oldAPK := verifyNativeUpdateDebtHook, verifyAPKRemovalDebtHook
	oldRemoval, oldFirewall := inspectRemovalTombstone, refusePendingFirewallTransactionHook
	oldRecovery, oldGuard := recoverPendingFirewallTransactionHook, preflightWireGuardPolicyTransition
	oldConfig := config.GlobalConfig
	t.Cleanup(func() {
		verifyNativeUpdateDebtHook, verifyAPKRemovalDebtHook = oldNative, oldAPK
		inspectRemovalTombstone, refusePendingFirewallTransactionHook = oldRemoval, oldFirewall
		recoverPendingFirewallTransactionHook, preflightWireGuardPolicyTransition = oldRecovery, oldGuard
		config.GlobalConfig = oldConfig
	})
	valid := filepath.Join(t.TempDir(), "synthetic.conf")
	if err := os.WriteFile(valid, []byte("SYSWARDEN_HA_ENABLED=n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := config.ParseConfigForInspection(valid); err != nil {
		t.Fatal(err)
	}
	recoverPendingFirewallTransactionHook = func() error { t.Fatal("dashboard attempted recovery"); return nil }
	for _, test := range []string{"approved", "missing", "borrowed", "canceled", "terminal", "firewall", "native", "removal", "wireguard", "replaced", "during checks"} {
		t.Run(test, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			cmd := syntheticCommandPath("tui")
			cmd.SetContext(ctx)
			owner := newOperationalCustodyFixture(t)
			changed := func() {
				t.Helper()
				if err := os.Rename(owner.path, owner.path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(owner.path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test != "missing" {
				if err := retainOperationalConfiguration(cmd, owner, func(context.Context) error { return nil }); err != nil {
					t.Fatal(err)
				}
			}
			if test == "borrowed" {
				other := syntheticCommandPath("tui")
				other.SetContext(cmd.Context())
				cmd = other
			}
			if test == "canceled" {
				cancel()
			}
			if test == "replaced" {
				changed()
			}
			refusal := func(name string) error {
				if test == name {
					return errors.New("pending operation")
				}
				return nil
			}
			verifyAPKRemovalDebtHook = func(context.Context) error { return nil }
			verifyNativeUpdateDebtHook = func(context.Context) error { return refusal("native") }
			inspectRemovalTombstone = func() (bool, error) { return test == "removal", nil }
			preflightWireGuardPolicyTransition = func() error { return refusal("wireguard") }
			refusePendingFirewallTransactionHook = func() error {
				if test == "during checks" {
					changed()
				}
				return refusal("firewall")
			}
			calls := 0
			err := dashboardTransition(cmd, func() bool { calls++; return calls == 1 || test != "terminal" })
			if (err == nil) != (test == "approved") || owner.closed != 0 {
				t.Fatalf("unexpected navigation or lost custody: %v", err)
			}
		})
	}
}
