//go:build linux

package network

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func requireOriginalJournalNativeLab(t *testing.T) {
	t.Helper()
	for path, want := range map[string]string{
		"/sys/class/dmi/id/sys_vendor":   "SysWarden Local Validation",
		"/sys/class/dmi/id/product_name": "SysWarden SSH Native Oracle",
		"/proc/1/comm":                   "systemd",
	} {
		// #nosec G304 -- Read-only fixed DMI and init-process paths authenticate the disposable native test guest.
		raw, err := os.ReadFile(path)
		if err != nil || strings.TrimSpace(string(raw)) != want {
			t.Fatal("refusing non-oracle native host", path, err)
		}
	}
	raw, err := os.ReadFile("/run/syswarden-journal-native-oracle/identity")
	if err != nil {
		t.Fatal(err)
	}
	identity := strings.TrimSpace(string(raw))
	if len(identity) != 36 || strings.Count(identity, "-") != 4 || strings.Trim(identity, "0123456789abcdef-") != "" {
		t.Fatal("invalid private native oracle identity")
	}
	// Firmware exposes the UUID to root only. Unprivileged synthetic producers
	// additionally use the same root-published identity and exact kernel command
	// line below; they never receive broader firmware or process permissions.
	if os.Geteuid() == 0 {
		actual, err := os.ReadFile("/sys/class/dmi/id/product_uuid")
		if err != nil || strings.ToLower(strings.TrimSpace(string(actual))) != identity {
			t.Fatal("native oracle identity mismatch")
		}
	}
	command, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(" "+strings.TrimSpace(string(command))+" ", " syswarden_ssh_oracle="+identity+" ") {
		t.Fatal("native oracle boot identity mismatch")
	}
	if _, err := os.Stat("/run/.containerenv"); !os.IsNotExist(err) {
		t.Fatal("full kernel oracle required")
	}
}

func TestOriginalJournalNativeSender(t *testing.T) {
	if os.Getenv("SYSWARDEN_ORIGINAL_JOURNAL_SENDER") != "1" {
		t.Skip("private native producer subprocess only")
	}
	requireOriginalJournalNativeLab(t)
	// The outer oracle authenticates the guest before spawning this unprivileged
	// producer. It can only submit a synthetic event to its native local journal.
	payload := os.Getenv("SYSWARDEN_ORIGINAL_JOURNAL_MESSAGE")
	if !strings.HasPrefix(payload, "blocked from ") {
		t.Fatal("unexpected synthetic event")
	}
	address := "/run/systemd/journal/socket"
	wire := "MESSAGE=" + payload + "\nPRIORITY=5\nSYSLOG_IDENTIFIER=syswarden-private-oracle\n"
	if os.Getenv("SYSWARDEN_ORIGINAL_JOURNAL_FORGE") == "1" {
		wire += "_UID=1001\n_EXE=/usr/local/libexec/syswarden-journal-native.test\n_PID=1\n"
	}
	if os.Getenv("SYSWARDEN_ORIGINAL_JOURNAL_TRANSPORT") == "syslog" {
		address = "/run/systemd/journal/dev-log"
		wire = fmt.Sprintf("<13>%s syswarden-private-oracle[%d]: %s", time.Now().Format("Jan _2 15:04:05"), os.Getpid(), payload)
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: address, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(wire)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
}

func TestOriginalJournalNativeStreamParent(t *testing.T) {
	if os.Getenv("SYSWARDEN_ORIGINAL_JOURNAL_STREAM") != "1" {
		t.Skip("private inherited-stream producer only")
	}
	requireOriginalJournalNativeLab(t)
	fmt.Println("private selected stream parent")
	fmt.Println("blocked from 208.67.222.222")
	command := exec.CommandContext(t.Context(), "/usr/local/libexec/syswarden-journal-foreign.test", "-test.run=^TestOriginalJournalNativeStreamChild$", "-test.v")
	command.Env = []string{"SYSWARDEN_ORIGINAL_JOURNAL_STREAM_CHILD=1"}
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
}
func TestOriginalJournalNativeStreamChild(t *testing.T) {
	if os.Getenv("SYSWARDEN_ORIGINAL_JOURNAL_STREAM_CHILD") != "1" {
		t.Skip("private foreign descendant only")
	}
	requireOriginalJournalNativeLab(t)
	fmt.Println("blocked from 208.67.222.222")
	time.Sleep(500 * time.Millisecond)
}

func TestOriginalJournalNativeRestrictedService(t *testing.T) {
	if os.Getenv("SYSWARDEN_ORIGINAL_JOURNAL_NATIVE") != "1" {
		t.Skip("explicit full-kernel native journal qualification only")
	}
	requireOriginalJournalNativeLab(t)
	if os.Geteuid() != 0 {
		t.Fatal("restricted root service required")
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"CapEff:\t", "CapPrm:\t", "CapBnd:\t"} {
		if !bytes.Contains(status, []byte(key+"000000000000300b\n")) {
			t.Fatal("actual production core capability boundary changed", key)
		}
	}
	if !bytes.Contains(status, []byte("NoNewPrivs:\t1\n")) {
		t.Fatal("production no-new-privileges boundary absent")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		t.Fatal(err)
	}
	if executable != "/usr/local/libexec/syswarden-journal-native.test" {
		t.Fatal("unexpected native fixture image")
	}
	manager := &recordingHAFirewallManager{}
	server := newUDSPolicyTestServer(t, manager)
	server.trustedSyslogProducers = map[string]uint32{executable: 1001}
	native, err := usesLocalSystemJournal()
	if err != nil || !native {
		t.Fatal("native journal not selected", err)
	}
	server.nativeJournal = true
	machine, boot, err := localJournalIDs()
	if err != nil {
		t.Fatal(err)
	}
	if err := validateLocalJournalRoots(machine); err != nil {
		t.Fatal("native journal roots refused", err)
	}
	count := func() int { manager.mu.Lock(); defer manager.mu.Unlock(); return len(manager.banned) }
	launch := func(uid int, image, message string, forge bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		args := []string{"--quiet", "--wait", "--pipe", "--collect", "--property=User=" + strconv.Itoa(uid), "--property=Group=" + strconv.Itoa(uid), "--setenv=SYSWARDEN_ORIGINAL_JOURNAL_SENDER=1", "--setenv=SYSWARDEN_ORIGINAL_JOURNAL_MESSAGE=" + message}
		if forge {
			args = append(args, "--setenv=SYSWARDEN_ORIGINAL_JOURNAL_FORGE=1")
		}
		if message == "blocked from 8.8.4.4" {
			args = append(args, "--setenv=SYSWARDEN_ORIGINAL_JOURNAL_TRANSPORT=syslog")
		}
		args = append(args, "--", image, "-test.run=^TestOriginalJournalNativeSender$", "-test.v")
		command := exec.CommandContext(ctx, "/usr/bin/systemd-run", args...) // #nosec G204 -- fixed native manager and synthetic arguments, after full-kernel private oracle identity checks
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("native original sender failed: %v %s", err, output)
		}
	}
	expect := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if count() == want {
				time.Sleep(300 * time.Millisecond)
				if count() == want {
					return
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("native original source effects=%d, want=%d", count(), want)
	}
	// A still-fresh entry from before this reader session must not be replayed.
	launch(1001, executable, "blocked from 208.67.220.220", false)
	server.wg.Add(1)
	go server.readOriginalJournalLoop()
	defer func() { server.cancel(); server.wg.Wait() }()
	// Allow the fixed child to enter its native follow operation. The positive
	// event below is the actual readiness proof; absence cannot count as success.
	time.Sleep(time.Second)
	launch(1001, executable, "blocked from 8.8.8.8", false)
	expect(1)
	launch(1001, executable, "blocked from 64.6.64.6 {"+strings.Repeat("x", 5000)+"}", false)
	expect(2)
	launch(1002, executable, "blocked from 1.1.1.1", true)
	launch(1001, "/usr/local/libexec/syswarden-journal-foreign.test", "blocked from 9.9.9.9", true)
	time.Sleep(time.Second)
	if count() != 2 {
		t.Fatal("unauthorized producer acquired journal authority")
	}
	// Selected stdout and a foreign descendant sharing that stream are both
	// refused. Native versions may identify the descendant independently or
	// retain opener attribution; neither case grants stdout authority.
	// #nosec G204 -- The authenticated disposable guest launches the fixed native test executable with literal systemd properties and test selection.
	stream := exec.CommandContext(t.Context(), "/usr/bin/systemd-run", "--quiet", "--wait", "--collect", "--property=User=1001", "--property=Group=1001", "--property=StandardOutput=journal", "--property=StandardError=journal", "--setenv=SYSWARDEN_ORIGINAL_JOURNAL_STREAM=1", "--", executable, "-test.run=^TestOriginalJournalNativeStreamParent$", "-test.v")
	if output, err := stream.CombinedOutput(); err != nil {
		t.Fatalf("native inherited stream: %v %s", err, output)
	}
	records := exec.CommandContext(t.Context(), "/usr/bin/journalctl", "--quiet", "--no-pager", "--output=json", "--output-fields=MESSAGE,_EXE,_UID,_PID,_TRANSPORT", "_UID=1001", "MESSAGE=blocked from 208.67.222.222")
	output, err := records.Output()
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(output), []byte("\n"))
	if len(lines) != 2 {
		t.Fatal("missing selected and inherited native stream observations")
	}
	selectedStream := false
	for _, line := range lines {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["_UID"] != "1001" || record["_TRANSPORT"] != "stdout" ||
			(record["_EXE"] != executable && record["_EXE"] != "/usr/local/libexec/syswarden-journal-foreign.test") {
			t.Fatal("native stream observation has unexpected source identity")
		}
		selectedStream = selectedStream || record["_EXE"] == executable
	}
	if !selectedStream {
		t.Fatal("selected native stdout did not reach the transport rejection boundary")
	}
	time.Sleep(time.Second)
	if count() != 2 {
		t.Fatal("foreign inherited stream authorized effects")
	}
	// A native journal rotation must keep the same attribution boundary.
	command := exec.CommandContext(t.Context(), "/usr/bin/journalctl", "--rotate")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("isolated journal rotation: %v %s", err, output)
	}
	launch(1001, executable, "blocked from 8.8.4.4", false)
	expect(3)
	// Stop only a verified direct journal-reader child to exercise supervised
	// recreation, without restarting journald or granting process-inspection caps.
	tasks, err := os.ReadDir("/proc/self/task")
	if err != nil {
		t.Fatal(err)
	}
	children := map[string]bool{}
	for _, task := range tasks {
		raw, err := os.ReadFile(fmt.Sprintf("/proc/self/task/%s/children", task.Name()))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		for _, value := range strings.Fields(string(raw)) {
			children[value] = true
		}
	}
	killed := 0
	for value := range children {
		pid, err := strconv.Atoi(value)
		if err != nil {
			t.Fatal(err)
		}
		target, err := os.Readlink("/proc/" + value + "/exe")
		if err == nil && target == "/usr/bin/journalctl" {
			process, err := os.FindProcess(pid)
			if err != nil {
				t.Fatal(err)
			}
			if err := process.Kill(); err != nil {
				t.Fatal(err)
			}
			killed++
		}
	}
	if killed != 1 {
		t.Fatalf("exact direct native reader count=%d", killed)
	}
	// Emit during the mandatory two-second retry interval. A tail-only restart
	// loses this event. Fresh catch-up must accept it once and retain earlier
	// cursor identities across the actual process replacement.
	launch(1001, executable, "blocked from 4.2.2.2", false)
	expect(4)
	time.Sleep(time.Second)
	if count() != 4 {
		t.Fatal("reader restart replayed earlier native events")
	}
	t.Log("native original journal delivery, forged metadata refusal, rotation and child restart passed under the unchanged production core capabilities", machine, boot)
}
