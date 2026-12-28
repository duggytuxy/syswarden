package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"syswarden-tui/pkg/investigation"
)

func triageInput(t *testing.T, data []byte, immutable bool) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("review", unix.MFD_CLOEXEC|unix.MFD_NOEXEC_SEAL|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if n, err := unix.Write(fd, data); err != nil || n != len(data) || unix.Fchmod(fd, 0400) != nil {
		t.Fatal("prepare input", err)
	}
	seals := unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
	if immutable {
		seals |= unix.F_SEAL_WRITE
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		t.Fatal(err)
	}
	ro, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(ro), "input")
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func triageSample(t *testing.T) ([]byte, []byte) {
	t.Helper()
	raw, err := os.ReadFile("../syswarden-core/alertview/testdata/triage.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	const digest = "17fa82f931aa66f6300cd175da1b480f40c71bf39f203df3ac94447adb7bbb48"
	if hex.EncodeToString(sum[:]) != digest {
		t.Fatal("fixture changed")
	}
	grant, err := json.Marshal(investigation.TriageGrant{
		Schema: "syswarden.triage-grant.v1", Scope: strings.Repeat("a", 64),
		Selection: "554d476b10bfc68da91825b654c27dc353e85bc6f501f1193ebde10dc1ca92f0",
		Revision:  7, SHA256: digest,
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw, grant
}

func runTriageReview(t *testing.T, args []string, page, grant *os.File, want bool) []byte {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	ok := reviewTriage(args, page, grant, f, func() time.Time { return time.Unix(1767225603, 0) })
	defer f.Close()
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	if err != nil || ok != want || (len(data) > 0) != want {
		t.Fatalf("review %v, got %d bytes: %v", ok, len(data), err)
	}
	return data
}

func TestPackagedTriageReplaysAuthorizedSelection(t *testing.T) {
	raw, g := triageSample(t)
	page, grant := triageInput(t, raw, true), triageInput(t, g, true)
	args := []string{"--v5-triage", "--trusted-fd=3"}
	all := runTriageReview(t, args, page, grant, true)
	subset := runTriageReview(t, append(args, "--l4-l7"), page, grant, true)
	if !bytes.Contains(all, []byte("Events 4/4 | Groups 3/3")) || !bytes.Contains(subset, []byte("Events 3/4 | Groups 2/3")) ||
		bytes.Contains(subset, []byte("L2")) || !bytes.Contains(subset, []byte("Peers 2 | Gaps 1")) {
		t.Fatal("filter changed scope or lost gaps")
	}
	for _, bad := range [][]string{nil, args[:1], args[1:], {"--v5-triage", "--trusted-fd=4"}, append(args, "--block")} {
		runTriageReview(t, bad, page, grant, false)
	}
}

func namedTriageInput(t *testing.T, data []byte) *os.File {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := root.WriteFile("input", data, 0600); err != nil {
		t.Fatal(err)
	}
	r, err := root.Open("input")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func TestPackagedTriageRejectsDowngradedTransport(t *testing.T) {
	raw, g := triageSample(t)
	args := []string{"--v5-triage", "--trusted-fd=3"}
	page, grant := triageInput(t, raw, true), triageInput(t, g, true)
	runTriageReview(t, args, triageInput(t, raw, false), grant, false)
	runTriageReview(t, args, page, triageInput(t, g, false), false)
	runTriageReview(t, args, page, page, false)
	runTriageReview(t, args, page, nil, false)
	runTriageReview(t, args, namedTriageInput(t, raw), grant, false)
	runTriageReview(t, args, page, namedTriageInput(t, g), false)
}

func TestPackagedTriagePreservesStandaloneResults(t *testing.T) {
	raw, g := triageSample(t)
	page, grant := triageInput(t, raw, true), triageInput(t, g, true)
	originalPage, originalGrant := namedTriageInput(t, raw), namedTriageInput(t, g)
	for _, options := range [][]string{nil, {"--l4-l7"}, {"--summary"}} {
		args := append([]string{"--trusted-fd=3"}, options...)
		file, err := os.CreateTemp(t.TempDir(), "standalone")
		if err != nil {
			t.Fatal(err)
		}
		if !investigation.RenderTriage(args, originalPage, originalGrant, file, func() time.Time { return time.Unix(1767225603, 0) }, false) {
			t.Fatal("standalone refused", options)
		}
		if _, err := file.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		prior, err := io.ReadAll(file)
		if closeErr := file.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || len(prior) == 0 {
			t.Fatal("missing standalone output", err)
		}
		upgraded := runTriageReview(t, append([]string{"--v5-triage"}, args...), page, grant, true)
		if !bytes.Equal(prior, upgraded) {
			t.Fatal("upgrade changed authorized view", options)
		}
	}
}

func TestPackagedTriageRejectsNamedAndOccupiedPipes(t *testing.T) {
	raw, g := triageSample(t)
	page, grant := triageInput(t, raw, true), triageInput(t, g, true)
	check := func(out *os.File, want bool) {
		t.Helper()
		ok := reviewTriage([]string{"--v5-triage", "--trusted-fd=3"}, page, grant, out, func() time.Time {
			return time.Unix(1767225603, 0)
		})
		if ok != want {
			t.Fatalf("delivery returned %v, want %v", ok, want)
		}
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := unix.Mkfifo(dir+"/channel", 0600); err != nil {
		t.Fatal(err)
	}
	reader, err := root.OpenFile("channel", os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	writer, err := root.OpenFile("channel", os.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	check(writer, false)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(reader); err != nil || len(b) != 0 {
		t.Fatal("named pipe received data", err)
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	check(w, true)
	check(w, false)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	want := runTriageReview(t, []string{"--v5-triage", "--trusted-fd=3"}, page, grant, true)
	if b, err := io.ReadAll(r); err != nil || !bytes.Equal(b, want) {
		t.Fatal("mixed delivery", err)
	}
}

func TestPackagedOverviewUsesOnlySealedFilteredReceipts(t *testing.T) {
	raw, g := triageSample(t)
	page, grant := triageInput(t, raw, true), triageInput(t, g, true)
	args := []string{"--v5-triage", "--trusted-fd=3", "--overview", "--l4-l7", "--stale-only"}
	out := runTriageReview(t, args, page, grant, true)
	got := strings.Join(strings.Fields(string(out)), " ")
	for _, want := range []string{"Events 1/4", "Peers 2 | Gaps 1", "L4 1 1 1 0", "L7 0 0 0 0", "Current enforcement unknown"} {
		if !strings.Contains(got, want) {
			t.Fatal("missing", want)
		}
	}
	if strings.Contains(got, "EventRef") || strings.Contains(got, "2026-01-01T00:00:01Z") {
		t.Fatal("overview disclosed hidden data")
	}
	runTriageReview(t, append(args, "--summary"), page, grant, false)
	runTriageReview(t, append(args, "--overview"), page, grant, false)
	runTriageReview(t, args, namedTriageInput(t, raw), grant, false)
}
