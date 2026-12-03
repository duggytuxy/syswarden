//go:build linux

package sshpolicy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSSHAttributeReaderPreservesEmptyLargeAndLongLists(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "attributes")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	expected, err := readSSHAttributes(int(file.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	values := map[string][]byte{"user.empty": {}, "user.short": []byte("private test value"), "user.large": bytes.Repeat([]byte("v"), 2048)}
	for i := range 24 {
		values[fmt.Sprintf("user.list-entry-%02d", i)] = []byte{byte(i)}
	}
	for name, value := range values {
		if err := unix.Fsetxattr(int(file.Fd()), name, value, 0); err != nil {
			if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EOPNOTSUPP) {
				t.Skip("fixture filesystem has no extended attributes")
			}
			t.Fatal(err)
		}
		expected[name] = value
	}
	actual, err := readSSHAttributes(int(file.Fd()))
	if err != nil || !reflect.DeepEqual(actual, expected) || actual["user.empty"] == nil {
		t.Fatal("bounded attribute read lost exact values", err)
	}
	for _, value := range actual {
		if len(value) > 0 {
			value[0] ^= 1
			break
		}
	}
	again, err := readSSHAttributes(int(file.Fd()))
	if err != nil || !reflect.DeepEqual(again, expected) {
		t.Fatal("returned attribute values alias another read", err)
	}
}
