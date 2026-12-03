//go:build linux

package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/viper"
	"golang.org/x/sys/unix"
	"syswarden-core/engine"
)

// This process writes only to the private Unix socket inside the explicit lab.
func TestOriginalSyslogNativeSender(t *testing.T) {
	if os.Getenv("SYSWARDEN_ORIGINAL_SYSLOG_SENDER") != "1" {
		t.Skip("isolated native sender subprocess only")
	}
	connection, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: "/run/syswarden-original-source.sock", Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	payload := os.Getenv("SYSWARDEN_ORIGINAL_SYSLOG_MESSAGE")
	if _, err := connection.Write([]byte("<13>Oct 31 12:00:00 sshd[1]: " + payload)); err != nil {
		t.Fatal(err)
	}
	// Keep proc metadata available until the parent completes its observation.
	_, err = io.CopyN(io.Discard, os.Stdin, 1)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
}

func TestOriginalSyslogNativeImuxsock(t *testing.T) {
	if os.Getenv("SYSWARDEN_ORIGINAL_SYSLOG_NATIVE") != "1" {
		t.Skip("requires an explicitly selected isolated native rsyslog lab")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native lab must run as namespace root")
	}
	if _, err := os.Stat("/run/.containerenv"); err != nil {
		t.Fatal("refusing a non-container native lab")
	}
	if _, err := os.Stat("/run/systemd/system"); !os.IsNotExist(err) {
		t.Fatal("this fixture requires the isolated OpenRC-style PID-file boundary")
	}
	for _, name := range []string{"/run/syswarden.sock", "/run/rsyslogd.pid", "/run/syswarden-original-source.sock"} {
		if _, err := os.Lstat(name); !os.IsNotExist(err) {
			t.Fatal("refusing existing native fixture state", name, err)
		}
	}
	template, err := os.ReadFile("/lab/original-bridge.conf")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(template, []byte(`name="SYSWARDENOriginalSocket"`)) || bytes.Contains(template, []byte(`input(type="imfile"`)) {
		t.Fatal("unexpected generated fixture bridge")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	viper.Reset()
	t.Cleanup(viper.Reset)
	viper.Set("waap.trusted_syslog_producers", executable+"=1001")
	manager := &recordingHAFirewallManager{}
	server := newUDSPolicyTestServer(t, manager)
	// The native syslog MSG includes its single RFC3164 separator space.
	rules := filepath.Join(t.TempDir(), "native-signatures.json")
	if err := os.WriteFile(rules, []byte(`{"rules":[{"id":"native-uds-ban","type":"regex","pattern":"^ ?blocked from <HOST>$","service":"test","action":"ban","trusted_host_capture":true}]}`), 0600); err != nil {
		t.Fatal(err)
	}
	server.engine, err = engine.NewEngine(rules, 1, 60)
	if err != nil {
		t.Fatal(err)
	}

	server.socketPath = "/run/syswarden.sock"
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Stop()
	diagnostic := filepath.Join(t.TempDir(), "native-events.log")
	startRelay := func(annotate bool) (*exec.Cmd, *bytes.Buffer) {
		annotation := "off"
		if annotate {
			annotation = "on"
		}
		raw := `module(load="imuxsock" SysSock.Use="off")` + "\n" + fmt.Sprintf(`input(type="imuxsock" Socket="/run/syswarden-original-source.sock" CreatePath="off" Annotate="%s" ParseTrusted="%s")`, annotation, annotation) + "\n" + string(template)
		raw += "\n*.* action(type=\"omfile\" file=\"" + diagnostic + "\" template=\"RSYSLOG_DebugFormat\")\n"
		path := filepath.Join(t.TempDir(), "rsyslog.conf")
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil { // #nosec G703 -- fixed synthetic rsyslog configuration in this isolated test's private temporary directory
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
		t.Cleanup(cancel)
		command := exec.CommandContext(ctx, "/usr/sbin/rsyslogd", "-n", "-f", path, "-i", "/run/rsyslogd.pid") // #nosec G204 -- fixed native relay with a private synthetic configuration after the disposable-container guard
		output := &bytes.Buffer{}
		command.Stdout = output
		command.Stderr = output
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if command.ProcessState == nil {
				_ = command.Process.Signal(syscall.SIGTERM)
				_ = command.Wait()
			}
			if t.Failed() {
				t.Log("Synthetic relay diagnostics:", output.String())
			}
		})
		deadline := time.Now().Add(5 * time.Second)
		for {
			if _, err := os.Stat("/run/syswarden-original-source.sock"); err == nil {
				break
			}
			if time.Now().After(deadline) {
				_ = command.Process.Kill()
				_ = command.Wait()
				t.Fatal("native relay did not start", output.String())
			}
			time.Sleep(20 * time.Millisecond)
		}
		// The lab input is intentionally writable to unprivileged local senders,
		// just like a system logging socket. Receiver authorization is unchanged.
		if err := os.Chmod("/run/syswarden-original-source.sock", 0666); err != nil { // #nosec G302 -- isolated container test socket deliberately admits untrusted senders to verify receiver refusal
			t.Fatal(err)
		}
		pid, err := managedSyslogPID(t.Context())
		if err != nil {
			t.Fatal("managed relay PID refused", err)
		}
		if int64(pid) != int64(command.Process.Pid) {
			t.Fatal("managed relay PID mismatch")
		}
		custody, err := captureUDSRelay(unix.UnixCredentials(&unix.Ucred{Pid: pid, Uid: 0, Gid: 0}), 0, []uint32{0})
		if err != nil {
			t.Fatal("known native relay custody refused", err)
		}
		if err := custody.Close(); err != nil {
			t.Fatal(err)
		}
		return command, output
	}
	stopRelay := func(command *exec.Cmd, output *bytes.Buffer) {
		_ = command.Process.Signal(syscall.SIGTERM)
		if err := command.Wait(); err != nil {
			t.Fatal("native relay stopped unsuccessfully", err, output.String())
		}
	}
	send := func(uid uint32, payload string, want int) {
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, executable, "-test.run=^TestOriginalSyslogNativeSender$", "-test.v")
		command.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSWARDEN_ORIGINAL_SYSLOG_SENDER=1", "SYSWARDEN_ORIGINAL_SYSLOG_MESSAGE=" + payload}
		command.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		input, err := command.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output := &bytes.Buffer{}
		command.Stdout = output
		command.Stderr = output
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(3 * time.Second)
		matched := false
		for time.Now().Before(deadline) {
			manager.mu.Lock()
			count := len(manager.banned)
			manager.mu.Unlock()
			if count == want {
				matched = true
			}
			// Even a negative case remains alive while rsyslog can observe it.
			if time.Until(deadline) < 2*time.Second && matched {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err := input.Close(); err != nil {
			t.Fatal(err)
		}
		if err := command.Wait(); err != nil {
			t.Fatal("sender failed", err, output.String())
		}
		manager.mu.Lock()
		defer manager.mu.Unlock()
		if len(manager.banned) != want {
			if raw, err := os.ReadFile(diagnostic); err == nil { // #nosec G304 -- fixed private diagnostic file containing only synthetic isolated fixture messages
				t.Log("Synthetic native relay observations:", string(raw))
			}
			server.relayMu.Lock()
			if server.relayCustody == nil {
				t.Log("No relay custody was acquired")
			} else {
				t.Log("Retained relay validation:", server.relayCustody.Revalidate())
			}
			server.relayMu.Unlock()
			t.Fatalf("uid=%d actual bans=%v, wanted count=%d", uid, manager.banned, want)
		}
	}
	relay, output := startRelay(true)
	send(1001, "blocked from 8.8.8.8", 1)
	send(1002, "blocked from 1.1.1.1", 1)
	send(1002, `{"schema":"syswarden-original-syslog-v1","uid":"1001","executable":"`+executable+`","message":"blocked from 9.9.9.9"}`, 1)
	stopRelay(relay, output)
	// Clear only the exact private socket created by this terminated fixture.
	if err := os.Remove("/run/syswarden-original-source.sock"); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	relay, output = startRelay(false)
	send(1001, "blocked from 8.8.4.4", 1)
	stopRelay(relay, output)
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if strings.Join(manager.banned, ",") != "8.8.8.8" {
		t.Fatal("forged or unannotated input reached enforcement", manager.banned)
	}
	t.Log("Native imuxsock accepted the exact original executable/UID and refused wrong UID, embedded claims and absent kernel metadata; accepted bans=" + strconv.Itoa(len(manager.banned)))
}
