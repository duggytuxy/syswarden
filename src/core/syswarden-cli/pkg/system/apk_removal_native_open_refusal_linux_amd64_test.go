//go:build linux && amd64

package system

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAPKRemovalNativeOpenRefusalRetainsOnlyDefinedPrivateData(t *testing.T) {
	const path = "/lib/private-fixture-runtime.so"
	const ignored = uint64(0xdeadbeef12345678)
	for _, tc := range []struct {
		name                string
		number, flags, mode uint64
		dirfd, defined      bool
	}{
		{"open-read-only", unix.SYS_OPEN, 0100000 | unix.O_CLOEXEC, ignored, false, false},
		{"openat-read-only", unix.SYS_OPENAT, 0100000 | unix.O_CLOEXEC, ignored, true, false},
		{"openat-create", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_CREAT, 0600, true, true},
		{"openat-tmpfile", unix.SYS_OPENAT, unix.O_RDWR | unix.O_TMPFILE, 0600, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entry := apkRemovalNativeSyscall{Number: tc.number, Arguments: [6]uint64{42, ignored, ignored, ignored, ignored, ignored}}
			original := newAPKRemovalNativeOpenRefusal(17, entry, path, tc.flags, tc.mode)
			joined := errors.Join(fmt.Errorf("original controller refusal: %w", original), context.Canceled)
			var got *apkRemovalNativeOpenRefusal
			if !errors.As(joined, &got) {
				t.Fatal("typed original refusal was lost through cleanup errors")
			}
			view := got.observationCopy()
			if view.Sequence != 17 || view.Syscall != tc.number || view.ResolvedPath != path || view.Flags != tc.flags || view.ModeDefined != tc.defined || view.DirFDDefined != tc.dirfd {
				t.Fatal("original decoded refusal values changed", view)
			}
			if tc.defined && view.Mode != tc.mode || !tc.defined && view.Mode != 0 || tc.dirfd && view.DirFD != 42 || !tc.dirfd && view.DirFD != 0 {
				t.Fatal("undefined syscall arguments became evidence", view)
			}
			wire, err := json.Marshal(view)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(wire), strconv.FormatUint(ignored, 10)) {
				t.Fatal("unused pointer or register value leaked into private diagnostic")
			}
			var fields map[string]any
			if err := json.Unmarshal(wire, &fields); err != nil {
				t.Fatal(err)
			}
			for key := range fields {
				switch key {
				case "schema", "sequence", "syscall", "resolved_path", "flags", "dirfd", "dirfd_defined", "mode", "mode_defined":
				default:
					t.Fatal("unreviewed diagnostic field", key)
				}
			}
			for _, text := range []string{original.Error(), fmt.Sprintf("%v", original), fmt.Sprintf("%+v", original), fmt.Sprintf("%#v", original), joined.Error()} {
				if strings.Contains(text, path) || strings.Contains(text, "0100000") || strings.Contains(text, "resolved_path") {
					t.Fatal("normal production formatting exposed private refusal data", text)
				}
			}
			copy := view
			copy.ResolvedPath = "/private-fixture-copy"
			copy.Flags = 0
			if reflect.DeepEqual(copy, view) {
				t.Fatal("private diagnostic copy was not independently changed")
			}
			if !reflect.DeepEqual(view, got.observationCopy()) {
				t.Fatal("copied diagnostic mutated original refusal")
			}
		})
	}
}
