//go:build linux

package firewall

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A helper flag or a stale namespace name cannot authorize fixture changes.
// ExtraFiles holds both original namespaces open across unshare and exec.
// Reading /proc of a parent in a different user namespace may be forbidden.
func requireKernelIsolation(t *testing.T, expectedNet string) {
	t.Helper()
	inheritedNet, netErr := os.Readlink("/proc/self/fd/3")
	inheritedUser, userErr := os.Readlink("/proc/self/fd/4")
	currentNet, currentNetErr := os.Readlink("/proc/self/ns/net")
	currentUser, currentUserErr := os.Readlink("/proc/self/ns/user")
	if netErr != nil || userErr != nil || currentNetErr != nil || currentUserErr != nil || os.Geteuid() != 0 ||
		!strings.HasPrefix(inheritedNet, "net:[") || !strings.HasPrefix(inheritedUser, "user:[") ||
		inheritedNet != expectedNet || inheritedNet == currentNet || inheritedUser == currentUser {
		t.Fatal("missing or unchanged user and network namespaces")
	}
	unix.CloseOnExec(3)
	unix.CloseOnExec(4)
	netNS, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal("missing test network namespace")
	}
	defer func() { _ = netNS.Close() }()
	fd, err := unix.IoctlRetInt(int(netNS.Fd()), unix.NS_GET_USERNS)
	if err != nil {
		t.Fatal("cannot verify test network owner")
	}
	defer func() { _ = unix.Close(fd) }()
	var owner, self unix.Stat_t
	if unix.Fstat(fd, &owner) != nil || unix.Stat("/proc/self/ns/user", &self) != nil || owner.Dev != self.Dev || owner.Ino != self.Ino {
		t.Fatal("the test user namespace must own the test network")
	}
}

// Use the production reader and generation witness. Only executable selection
// differs inside the user namespace where the system binary has an unmapped owner.
func requireKernelStructure(t *testing.T, input, ingress, forward string) {
	t.Helper()
	lock := filepath.Join(t.TempDir(), "runtime.lock")
	if err := os.WriteFile(lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	before, err := readNFTListGeneration(t.Context())
	if err != nil {
		t.Fatal("missing pre-read generation")
	}
	got, err := observeFirewallStructureWith(t.Context(), lock, func(string) (nftCommandRunner, error) {
		return ipv6KernelCommandRunner{}, nil
	}, readNFTListGeneration)
	if err != nil {
		t.Fatal("cannot read isolated policy")
	}
	after, err := readNFTListGeneration(t.Context())
	if err != nil || *before != *after || got.Generation != before.Generation || got.Generation == 0 {
		t.Fatal("observation changed policy or lost generation binding")
	}
	if got.Input != input || got.Ingress != ingress || got.Forward != forward {
		t.Fatalf("isolated structure got %s/%s/%s, expected %s/%s/%s", got.Input, got.Ingress, got.Forward, input, ingress, forward)
	}
}

// Run only inside the existing disposable ownership test after its mutation
// refusal. Restore from the exact synthetic source, never from observed state.
func runEnforcementRecovery(t *testing.T, nft func(string, ...string) []byte, source string) {
	t.Helper()
	nft("table inet sw_independent { chain retained { counter; }\n}\n", "-f", "-")
	canary := func() []byte { return nft("", "-j", "list", "table", "inet", "sw_independent") }
	initial := canary()
	check := func(input, ingress, forward string) {
		t.Helper()
		requireKernelStructure(t, input, ingress, forward)
		if !bytes.Equal(initial, canary()) {
			t.Fatal("independent test policy changed")
		}
	}
	check("mismatch", "matched", "matched")
	nft("", "add", "rule", "inet", "syswarden", "docker_protect", "counter")
	check("mismatch", "matched", "mismatch")
	nft("", "delete", "table", "netdev", "syswarden_hw_drop")
	check("mismatch", "missing", "mismatch")
	nft("", "delete", "table", "inet", "syswarden")
	check("missing", "missing", "missing")
	if _, err := (ipv6KernelCommandRunner{}).Run(t.Context(), nil, "add", "element", "inet", "syswarden", "banned_ips", "{", "192.0.2.10", "}"); err == nil {
		t.Fatal("absent fixture accepted a set update")
	}
	check("missing", "missing", "missing")
	nft(source, "-f", "-")
	check("matched", "matched", "matched")
	fmt.Println(kernelRecoveryMark)
}

const (
	kernelRecoveryMark = "SYSWARDEN_KERNEL input-ingress-replay"
	kernelForwardMark  = "SYSWARDEN_KERNEL forward-packet-replay"
)

// A zero exit also occurs for an empty selection or a skipped Go test. Accept
// exactly one named child and the expected phase marker before its pass line.
func completeKernelTranscript(data, name, marker string) bool {
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	if len(lines) < 4 || lines[0] != "=== RUN   "+name || lines[len(lines)-1] != "PASS" ||
		!regexp.MustCompile(`^--- PASS: `+regexp.QuoteMeta(name)+` \([0-9]+\.[0-9]+s\)$`).MatchString(lines[len(lines)-2]) {
		return false
	}
	seen := false
	for _, line := range lines[1 : len(lines)-2] {
		if line == marker && !seen {
			seen = true
			continue
		}
		if !strings.HasPrefix(line, "    ") || strings.Contains(line, "SYSWARDEN_KERNEL") {
			return false
		}
	}
	return seen
}

func requireKernelChild(t *testing.T, cmd *exec.Cmd, marker string) {
	t.Helper()
	parentNet, err := os.Open("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parentNet.Close() }()
	parentUser, err := os.Open("/proc/self/ns/user")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = parentUser.Close() }()
	cmd.ExtraFiles = []*os.File{parentNet, parentUser}
	out := &boundedNFTCommandOutput{limit: 1 << 20}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Run(); err != nil {
		t.Fatalf("isolated kernel regression: %v\n%s", err, out.content.String())
	}
	if out.exceeded || !completeKernelTranscript(out.content.String(), t.Name(), marker) {
		t.Fatal("incomplete or ambiguous kernel test result")
	}
	t.Log(marker)
}

func TestEnforcementKernelTranscript(t *testing.T) {
	const name = "TestKernel"
	const run = "=== RUN   " + name + "\n"
	const phase = kernelForwardMark + "\n"
	const end = "--- PASS: " + name + " (0.32s)\nPASS\n"
	if !completeKernelTranscript(run+"    test.go:42: sample\n"+phase+end, name, kernelForwardMark) {
		t.Fatal("complete run rejected")
	}
	for i, bad := range []string{"", "PASS\n", run + end, run + phase, run + phase + phase + end, run + kernelRecoveryMark + "\n" + end, run + phase + "--- SKIP: TestKernel (0.01s)\nPASS\n", run + run + phase + end, run + phase + end + "PASS\n", run + phase + "FAIL\n" + end, run + end + phase, run + phase + strings.Replace(end, name, name+"Other", 1)} {
		if completeKernelTranscript(bad, name, kernelForwardMark) {
			t.Fatalf("invalid result %d accepted", i)
		}
	}
}
