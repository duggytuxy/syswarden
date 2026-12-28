package main

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"syswarden-tui/pkg/investigation"
)

func sealedFixture(t *testing.T, data []byte, seals int) *os.File {
	t.Helper()
	fd, err := unix.MemfdCreate("terminal-test", unix.MFD_CLOEXEC|unix.MFD_NOEXEC_SEAL|unix.MFD_ALLOW_SEALING)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	if err := unix.Fchmod(fd, 0400); err != nil {
		t.Fatal(err)
	}
	if n, err := unix.Write(fd, data); err != nil || n != len(data) {
		t.Fatal("write", err)
	}
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, seals); err != nil {
		t.Fatal(err)
	}
	in, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	f := os.NewFile(uintptr(in), "sealed-review-test")
	t.Cleanup(func() { _ = f.Close() })
	return f
}

func TestSealedBlockRequiresBothImmutableInputs(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-page.json")
	if err != nil {
		t.Fatal(err)
	}
	page, g := checkedSample(t, bytes.TrimSpace(raw), "syswarden.block-page-grant.v1", "d0649eab1a8ff53e61aae951a041aba555976e48ed1b0d3884e598eb30cf9623")
	g.Selection = "5bef77583c4ca0d37cb595e98561576c0f63fa839cf272967112c72899086bb5"
	trust, err := json.Marshal(g)
	if err != nil {
		t.Fatal(err)
	}
	const full = unix.F_SEAL_WRITE | unix.F_SEAL_SHRINK | unix.F_SEAL_GROW | unix.F_SEAL_SEAL
	if investigation.FullySealedTriageInput(full) {
		t.Fatal("missing execution seal accepted")
	}
	for _, phase := range []string{"valid", "named-page", "named-grant", "write", "grow", "shrink", "freeze", "alias", "regular-mode", "deadline", "offset", "changed-mode", "mixed"} {
		t.Run(phase, func(t *testing.T) {
			args := []string{"--trusted-fd=3", "--sealed-block"}
			v, out := pageDelivery(t, page, g)
			mask := map[string]int{"write": unix.F_SEAL_WRITE, "grow": unix.F_SEAL_GROW, "shrink": unix.F_SEAL_SHRINK, "freeze": unix.F_SEAL_SEAL}
			if phase != "named-page" {
				v.page = sealedFixture(t, page, full&^mask[phase])
			}
			if phase != "named-grant" {
				v.trust = sealedFixture(t, trust, full)
			}
			switch phase {
			case "alias":
				v.trust = v.page
			case "regular-mode":
				args[1] = "--block"
			case "mixed":
				args = append(args, "--block")
			case "offset":
				if _, err := v.trust.Seek(1, 0); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			v.now = func() time.Time {
				calls++
				if calls == 2 {
					if phase == "deadline" {
						return time.Unix(1767225650, 0)
					}
					if phase == "changed-mode" {
						if err := v.trust.Chmod(0600); err != nil {
							t.Fatal(err)
						}
					}
				}
				return time.Unix(1767225620, 0)
			}
			ok := v.run(args, out)
			got := output(t, out)
			if phase == "valid" {
				if !ok || calls != 2 || !strings.Contains(got, "Selected control only: effective") || strings.Contains(got, g.Scope) {
					t.Fatal("sealed launch failed")
				}
			} else if ok || got != "" {
				t.Fatal("private output after refusal")
			}
		})
	}
}

func TestBlockOutputRefusesPipeReplacement(t *testing.T) {
	raw, err := os.ReadFile("../../../../../testdata/contracts/v5-block-page.json")
	if err != nil {
		t.Fatal(err)
	}
	page, g := checkedSample(t, bytes.TrimSpace(raw), "syswarden.block-page-grant.v1", "d0649eab1a8ff53e61aae951a041aba555976e48ed1b0d3884e598eb30cf9623")
	g.Selection = "5bef77583c4ca0d37cb595e98561576c0f63fa839cf272967112c72899086bb5"
	pipe := func() (*os.File, *os.File) {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = r.Close(); _ = w.Close() })
		return r, w
	}
	for _, replace := range []bool{false, true} {
		v, _ := pageDelivery(t, page, g)
		original, out := pipe()
		second, other := pipe()
		calls := 0
		v.now = func() time.Time {
			calls++
			if replace && calls == 2 {
				from, to := other.Fd(), out.Fd()
				if from > math.MaxInt32 || to > math.MaxInt32 || unix.Dup3(int(from), int(to), unix.O_CLOEXEC) != nil {
					t.Fatal("pipe replacement failed")
				}
			}
			return time.Unix(1767225620, 0)
		}
		accepted := v.run([]string{"--trusted-fd=3", "--block"}, out)
		if err := out.Close(); err != nil {
			t.Fatal(err)
		}
		if err := other.Close(); err != nil {
			t.Fatal(err)
		}
		first, err := io.ReadAll(io.LimitReader(original, 4096))
		if err != nil || calls != 2 || accepted == replace || (len(first) > 0) != accepted {
			t.Fatal("unexpected output decision")
		}
		if data, err := io.ReadAll(io.LimitReader(second, 4096)); err != nil || len(data) != 0 {
			t.Fatal("page reached replacement pipe")
		}
	}
}
