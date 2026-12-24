package main

import (
	"os"
	"testing"
)

func TestScheduledSearchPathIsIndependentOfCaller(t *testing.T) {
	caller := t.TempDir()
	for _, tc := range []struct {
		args  []string
		fixed bool
	}{
		{[]string{"update-feeds"}, true}, {[]string{"reload", "--no-restart"}, true},
		{nil, false}, {[]string{"update-feeds", "--help"}, false}, {[]string{"reload"}, false}, {[]string{"audit"}, false},
	} {
		t.Setenv("PATH", caller)
		if err := prepareScheduledPath(tc.args); err != nil {
			t.Fatal(err)
		}
		want := caller
		if tc.fixed {
			want = "/usr/sbin:/usr/bin:/sbin:/bin"
		}
		if got := os.Getenv("PATH"); got != want {
			t.Fatalf("path for %v: %q", tc.args, got)
		}
	}
}
