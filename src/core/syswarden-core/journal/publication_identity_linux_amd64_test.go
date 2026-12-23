package journal

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPublicationIdentityCoversBothFiles(t *testing.T) {
	for _, suffix := range []string{"", ".checkpoint"} {
		t.Run("entry"+suffix, func(t *testing.T) {
			dir, path := testDirectory(t)
			_, trust := exportSource(t, dir, 2)
			id, err := ObservePublication(dir, testName)
			if err != nil || !id.Matches(dir, testName) {
				t.Fatal("missing publication", err)
			}
			if _, _, err := ReadBoundWindow(dir, testName, trust); err != nil || !id.Matches(dir, testName) {
				t.Fatal("read changed publication identity", err)
			}
			entry := filepath.Join(path, testName+suffix)
			stamp := time.Unix(1, 0)
			if err := os.Chtimes(entry, stamp, stamp); err != nil || id.Matches(dir, testName) {
				t.Fatal("missed metadata change", err)
			}
			if err := os.Rename(entry, entry+".held"); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(entry+".held", entry); err != nil {
				t.Fatal(err)
			}
			if _, err := ObservePublication(dir, testName); err != ErrUnsafeStorage {
				t.Fatal("followed a symbolic link")
			}
		})
	}
}

func TestPublicationIdentityRequiresCompletePair(t *testing.T) {
	dir, _ := testDirectory(t)
	for _, name := range []string{"../" + testName, testName} {
		if _, err := ObservePublication(dir, name); err != ErrUnsafeStorage {
			t.Fatal("accepted invalid or missing publication")
		}
	}
	if _, err := ObservePublication(nil, testName); err != ErrUnsafeStorage {
		t.Fatal("accepted missing directory")
	}
}

func TestPublicationIdentityRefusesPending(t *testing.T) {
	dir, path := testDirectory(t)
	exportSource(t, dir, 2)
	pending, _ := checkpointNames(testName)
	if err := os.WriteFile(filepath.Join(path, pending), []byte("pending"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ObservePublication(dir, testName); err != ErrUnsafeStorage {
		t.Fatal("accepted a disputed checkpoint")
	}
}
