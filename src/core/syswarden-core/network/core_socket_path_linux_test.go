//go:build linux

package network

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
)

func startCoreSocketFixture(kind, path string) (func(), error) {
	manager := &recordingHAFirewallManager{}
	if kind == "control" {
		server, err := startRuntimeControlServerAt(path, os.Geteuid(), manager)
		if err != nil {
			return nil, err
		}
		return server.Stop, nil
	}
	server := NewUDSServer(context.Background(), path, nil, manager, nil)
	if err := server.Start(); err != nil {
		server.Stop()
		return nil, err
	}
	return server.Stop, nil
}

func TestCoreSocketProducersPreserveExistingNames(t *testing.T) {
	for _, producer := range []string{"control", "logging"} {
		for _, kind := range []string{"file", "directory", "dangling-link", "abandoned-socket", "live-socket"} {
			t.Run(producer+"/"+kind, func(t *testing.T) {
				path := filepath.Join(runtimeControlTestDirectory(t), "endpoint")
				switch kind {
				case "file":
					if err := os.WriteFile(path, []byte("administrator file"), 0600); err != nil {
						t.Fatal(err)
					}
				case "directory":
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				case "dangling-link":
					if err := os.Symlink("administrator-target", path); err != nil {
						t.Fatal(err)
					}
				default:
					listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
					if err != nil {
						t.Fatal(err)
					}
					listener.SetUnlinkOnClose(false)
					if err := os.Chmod(path, 0600); err != nil {
						t.Fatal(err)
					}
					if kind == "abandoned-socket" {
						if err := listener.Close(); err != nil {
							t.Fatal(err)
						}
					} else {
						defer listener.Close()
					}
				}
				before, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				stop, err := startCoreSocketFixture(producer, path)
				if err == nil {
					stop()
					t.Fatal("Core replaced a pre-existing endpoint")
				}
				after, err := os.Lstat(path)
				if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
					t.Fatal("Core changed a pre-existing endpoint", err)
				}
			})
		}
	}
}

func TestCoreSocketShutdownRetiresOnlyItsOriginalName(t *testing.T) {
	for _, producer := range []string{"logging", "control"} {
		t.Run(producer, func(t *testing.T) {
			parent := runtimeControlTestDirectory(t)
			path := filepath.Join(parent, "endpoint")
			stop, err := startCoreSocketFixture(producer, path)
			if err != nil {
				t.Fatal(err)
			}
			stop()
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("Graceful shutdown retained its own socket", err)
			}
			stop, err = startCoreSocketFixture(producer, path)
			if err != nil {
				t.Fatal("Restart after graceful shutdown failed", err)
			}
			defer stop()
			old := filepath.Join(parent, "moved-by-administrator")
			if err := os.Rename(path, old); err != nil {
				t.Fatal(err)
			}
			foreign, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
			if err != nil {
				t.Fatal(err)
			}
			defer foreign.Close()
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			stop()
			stop()
			after, err := os.Lstat(path)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("Graceful shutdown removed a replacement socket", err)
			}
			if _, err := os.Lstat(old); err != nil {
				t.Fatal("Graceful shutdown followed the moved socket to another name", err)
			}
		})
	}
}

func TestLoggingSocketStartupFailureRetiresOnlyBoundInode(t *testing.T) {
	for _, replace := range []bool{false, true} {
		path := filepath.Join(runtimeControlTestDirectory(t), "endpoint")
		errSetup := errors.New("fixture configuration refused")
		var before os.FileInfo
		configure := func(_ *net.UnixConn, original string) (udsProducerIdentity, error) {
			if replace {
				if err := os.Rename(path, path+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("administrator file"), 0600); err != nil {
					t.Fatal(err)
				}
				var err error
				before, err = os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
			}
			// The setup descriptor still names the original inode if its public
			// name was replaced between binding and access configuration.
			if err := os.Chmod(original, 0660); err != nil { // #nosec G302 -- Reproduce the group-writable socket mode applied by the native producer.
				t.Fatal(err)
			}
			return udsProducerIdentity{}, errSetup
		}
		_, _, _, err := listenUDSProducer(path, configure)
		if !errors.Is(err, errSetup) {
			t.Fatal("Expected the post-bind setup refusal", err)
		}
		after, err := os.Lstat(path)
		if replace {
			if err != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
				t.Fatal("Setup failure changed a replacement inode", err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal("Setup failure left its bound socket behind", err)
		}
	}
}
