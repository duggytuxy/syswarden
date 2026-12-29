//go:build linux

package system

import (
	"errors"
	"io"
	"os"
	"testing"
)

func TestNativeExecutablePublication(t *testing.T) {
	for _, target := range []struct {
		name   string
		finish func(*os.File, error) error
		mode   os.FileMode
	}{
		{"private", finishPrivateNativeExecutable, 0700},
		{"apk", finishAPKTransitionGate, 0755},
	} {
		for _, attempt := range []struct {
			name string
			err  error
			want os.FileMode
		}{
			{"complete", nil, target.mode},
			{"incomplete", io.ErrShortWrite, 0600},
		} {
			t.Run(target.name+"/"+attempt.name, func(t *testing.T) {
				file, err := os.CreateTemp(t.TempDir(), "publication-")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := file.WriteString("inert fixture"); err != nil {
					_ = file.Close()
					t.Fatal(err)
				}
				if err := target.finish(file, attempt.err); !errors.Is(err, attempt.err) {
					t.Fatalf("finish returned %v, want %v", err, attempt.err)
				}
				if _, err := file.Stat(); !errors.Is(err, os.ErrClosed) {
					t.Fatalf("descriptor still open or unexpected status: %v", err)
				}
				info, err := os.Stat(file.Name())
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode() != attempt.want {
					t.Fatalf("mode %v, want %v", info.Mode(), attempt.want)
				}
			})
		}
	}
}
