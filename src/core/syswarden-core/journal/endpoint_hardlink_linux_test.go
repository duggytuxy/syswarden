package journal

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

const (
	endpointLinkCreated = "cross-UID endpoint link created"
	endpointLinkDenied  = "cross-UID endpoint link denied"
)

func endpointLinkAlias(entry string) string {
	// Reserve the socket's actual basename for the later fake-service case.
	return "endpoint-link-" + entry
}

func crossUIDEndpointDirectory(t *testing.T, path string) *os.File {
	t.Helper()
	if err := os.Mkdir(path, 0750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, 0, adversaryID); err != nil {
		t.Fatal(err)
	}
	dir, err := openFixtureDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	return dir
}

func testEndpointHardlinkBoundary(t *testing.T, work, canary string, authority LocalAuthorityConfig, entry string) {
	t.Helper()
	path := filepath.Join(work, "endpoint-"+entry)
	dir := crossUIDEndpointDirectory(t, path)
	pin, pinPath := testDirectory(t)
	config := AuthorityServerConfig{Authority: authority, Transport: testTransportLimits(), Directory: dir, PinDirectory: pin, GroupID: adversaryID, AcceptInterval: MinAuthorityAcceptInterval}
	server := testServer(t, config)
	target, alias := filepath.Join(path, entry), filepath.Join(canary, endpointLinkAlias(entry))
	paths := []string{path, filepath.Join(path, AuthoritySocketName), filepath.Join(path, AuthorityEndpointRecordName), pinPath, filepath.Join(pinPath, AuthorityEndpointPinName)}
	expected := endpointRecoverySnapshot(t, paths)
	original := expected[target]
	if len(expected) != len(paths) || original.Links != 1 {
		t.Fatal("incomplete endpoint fixture")
	}
	if _, err := os.Lstat(alias); !errors.Is(err, unix.ENOENT) {
		t.Fatal("unexpected preexisting endpoint alias", err)
	}

	result := runAdversary(t, canary, "endpoint-hardlink", entry, nil)
	if strings.Count(result, endpointLinkCreated)+strings.Count(result, endpointLinkDenied) != 1 {
		t.Fatal("missing or ambiguous endpoint link outcome")
	}
	if strings.Contains(result, endpointLinkDenied) {
		if _, err := os.Lstat(alias); !errors.Is(err, unix.ENOENT) {
			t.Fatal("denied link left an alias", err)
		}
		requireEndpointRecoverySnapshot(t, expected, paths)
		if err := server.socket.Attest(); err != nil {
			t.Fatal("endpoint unusable after kernel denial", err)
		}
		// Exercise the same refusal path on kernels that prevented the link.
		// The owner creates its control in the parent-controlled directory.
		t.Log("kernel denied cross-UID link, testing refusal with an owner-created link")
		alias = filepath.Join(work, "owner-link-"+entry)
		if err := os.Link(target, alias); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Log("kernel permitted cross-UID link, testing endpoint refusal")
	}

	// Only the target link count and inode change time may differ. Inspect
	// the untrusted alias without opening it or following a symlink.
	var linked, other unix.Stat_t
	if err := unix.Lstat(target, &linked); err != nil || linked.Nlink != 2 {
		t.Fatal("endpoint link count did not increase by one", err)
	}
	if err := unix.Lstat(alias, &other); err != nil || !sameStamp(linked, other) {
		t.Fatal("alias does not identify the endpoint inode", err)
	}
	original.Links, original.Changed = 2, linked.Ctim
	expected[target] = original
	requireEndpointRecoverySnapshot(t, expected, paths)

	// Start workers only after the probe so the first admission check must
	// see the extra link. No peer activity is needed to wake a blocked accept.
	if err := server.socket.Attest(); !errors.Is(err, ErrAuthorityEndpoint) {
		t.Fatal("linked endpoint attested", err)
	}
	if err := transportResult(t, runServer(server)); !errors.Is(err, ErrAuthorityEndpoint) {
		t.Fatal("linked endpoint did not stop admission", err)
	}
	if st := server.Status(); st.Running || !st.Closing || st.Active != 0 || st.Accepted != 0 || st.Completed != 0 {
		t.Fatal("unsafe endpoint served a peer or failed to drain", st)
	}
	if err := server.Close(); !errors.Is(err, ErrAuthorityEndpoint) {
		t.Fatal("endpoint cleanup failure lost", err)
	}
	if next, err := OpenLocalAuthorityServer(config); next != nil || !errors.Is(err, ErrAuthorityEndpoint) {
		if next != nil {
			_ = next.Close()
		}
		t.Fatal("linked endpoint not refused at restart", err)
	}
	requireEndpointRecoverySnapshot(t, expected, paths)
	if err := unix.Lstat(alias, &other); err != nil || !sameStamp(linked, other) {
		t.Fatal("endpoint cleanup changed the alias", err)
	}
}
