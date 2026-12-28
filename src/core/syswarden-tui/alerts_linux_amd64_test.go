package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/gdamore/tcell/v2"
	"golang.org/x/sys/unix"
)

func drawDashboardAlerts(t *testing.T, d dashboardAlerts, width, height int) string {
	t.Helper()
	screen := tcell.NewSimulationScreen("UTF-8")
	if err := screen.Init(); err != nil {
		t.Fatal(err)
	}
	defer screen.Fini()
	screen.SetSize(width, height)
	panel := d.panel()
	panel.SetRect(0, 0, width, height)
	panel.Draw(screen)
	var out strings.Builder
	for y := range height {
		for x := range width {
			text, _, _ := screen.Get(x, y)
			out.WriteString(text)
		}
		out.WriteByte('\n')
	}
	return out.String()
}

func TestDashboardAlertPickerRequiresLocalConfirmation(t *testing.T) {
	key := func(k tcell.Key, ch rune) *tcell.EventKey { return tcell.NewEventKey(k, ch, tcell.ModNone) }
	open, enter := key(tcell.KeyRune, 'a'), key(tcell.KeyEnter, 0)
	var d dashboardAlerts
	if !strings.Contains(dashboardAlertTitle("local"), "a Local alerts") || strings.Contains(dashboardAlertTitle("peer"), "alerts") {
		t.Fatal("source scope unclear in header")
	}
	if d.key(open, false, true) || d.key(open, true, false) || d.key(enter, true, true) || d.open {
		t.Fatal("opened outside the local registry")
	}
	if !d.key(open, true, true) || !d.open || d.confirmed {
		t.Fatal("opening the picker must require a separate confirmation")
	}
	for _, c := range "ubwh" {
		if !d.key(key(tcell.KeyRune, c), true, false) || d.confirmed {
			t.Fatal("legacy shortcut leaked out of the picker")
		}
	}
	d.key(key(tcell.KeyDown, 0), true, false)
	d.key(key(tcell.KeyRune, 'f'), true, false)
	for _, size := range [][2]int{{60, 24}, {80, 24}, {120, 40}, {150, 45}} {
		out := drawDashboardAlerts(t, d, size[0], size[1])
		for _, label := range []string{"SYSwarden | Local alerts | READ ONLY", "> WAF", "No replay", "Enter Start", "Esc Cancel", "Silence cannot verify"} {
			if !strings.Contains(out, label) {
				t.Fatalf("missing %q in %dx%d", label, size[0], size[1])
			}
		}
	}
	d.key(key(tcell.KeyEscape, 0), true, false)
	if d.open || d.confirmed || !d.finish(nil, true) {
		t.Fatal("cancel requested a viewer")
	}
	d.key(open, true, true)
	d.key(enter, false, false)
	if d.open || d.confirmed {
		t.Fatal("remote node accepted a local selection")
	}
	for i, source := range []string{"ALL", "KERNEL", "WAF"} {
		d = dashboardAlerts{}
		d.key(open, true, true)
		for range i {
			d.key(key(tcell.KeyDown, 0), true, false)
		}
		d.key(enter, true, false)
		if !d.confirmed || d.finish(nil, true) {
			t.Fatal("accepted a missing channel")
		}
		read, write, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer read.Close()
		defer write.Close()
		if d.finish(write, false) || !d.finish(write, true) || write.Close() != nil {
			t.Fatal("selection delivery did not require a local node")
		}
		got, err := io.ReadAll(read)
		if err != nil || string(got) != "syswarden.alerts.v1 "+source+"\n" {
			t.Fatal("unexpected dashboard message")
		}
	}
}

func TestDashboardAlertNavigationRequiresAnonymousWritePipe(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	defer write.Close()
	temp, err := os.CreateTemp(t.TempDir(), "ordinary")
	if err != nil {
		t.Fatal(err)
	}
	defer temp.Close()
	t.Setenv("SYSWARDEN_TUI_NAVIGATION", "unsupported")
	if dashboardAlertsPipe(int(write.Fd())) != nil {
		t.Fatal("wrong protocol accepted")
	}
	t.Setenv("SYSWARDEN_TUI_NAVIGATION", "alerts-v1")
	if dashboardAlertsPipe(int(read.Fd())) != nil || dashboardAlertsPipe(int(temp.Fd())) != nil {
		t.Fatal("read end or regular file accepted")
	}
	fd, err := unix.Dup(int(write.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	out := dashboardAlertsPipe(fd)
	if out == nil {
		t.Fatal("pipe rejected")
	}
	defer out.Close()
	flags, err := unix.FcntlInt(out.Fd(), unix.F_GETFD, 0)
	if err != nil || flags&unix.FD_CLOEXEC == 0 {
		t.Fatal("dashboard channel would be inherited")
	}
}
