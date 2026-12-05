//go:build linux

package system

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// Native replacement leaves the original daemon running. This observation
// binds that exact process and the unchanged protection separately from package
// registration. It does not claim that the candidate daemon consumed policy.
type nativeActiveProtection struct {
	Schema     string           `json:"schema"`
	HostSHA256 string           `json:"host_sha256"`
	Core       apkNativeProcess `json:"original_core"`
}

const nativeActiveProtectionSchema = "syswarden-active-native-protection/v1"

type nativeActiveHostState struct {
	Schema      string
	Backend     string
	Services    []activationHostService
	Scheduler   CronDProviderEvidence
	ProofSHA256 string
	CronSHA256  string
	NFTSHA256   string
	Kernel      nativeInactiveKernelState
	Interfaces  []activationHostInterface
}

func (evidence *nativeActiveProtection) valid() bool {
	if evidence == nil || evidence.Schema != nativeActiveProtectionSchema || !validSHA256(evidence.HostSHA256) || evidence.Core.PID <= 1 || evidence.Core.ParentPID <= 0 || evidence.Core.Start == 0 || !validSHA256(evidence.Core.Executable.SHA256) {
		return false
	}
	identity := evidence.Core.Executable.Identity
	return identity.Inode != 0 && identity.Mode&0170000 == 0100000 && identity.Mode&0022 == 0 && identity.UID == 0 && identity.GID == 0 && identity.Size > 0 && identity.Links <= 1
}

func attestNativeActiveProtection(original, current *nativeActiveProtection, replaced bool) error {
	if !original.valid() || !current.valid() || original.HostSHA256 != current.HostSHA256 {
		return errors.New("active native replacement changed original host protection")
	}
	phase := "pre-upgrade"
	if replaced {
		phase = "post-commit"
	}
	if !sameAPKCoordinatorProcess(current.Core, original.Core, phase) {
		return errors.New("active native replacement lost the exact original running daemon")
	}
	return nil
}

func observeNativeActiveProtection(ctx context.Context, backend string, ha bool, nft func(context.Context) (string, error)) (*nativeActiveProtection, error) {
	if ctx == nil || nft == nil || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 || runtime.GOARCH != "amd64" || !IsAlpine() {
		return nil, errors.New("active preservation requires root Linux AMD64 Alpine and independent firewall observation")
	}
	if err := nativeOpenRCEnvironment(); err != nil {
		return nil, err
	}
	if err := requireActivationServiceManager(true, classifyServiceManagerRuntime); err != nil {
		return nil, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	capture := func(check context.Context) (*nativeActiveProtection, error) {
		return captureNativeActiveProtection(check, backend, ha, nft)
	}
	return stableNativeActiveProtection(ctx, capture)
}

func stableNativeActiveProtection(ctx context.Context, capture func(context.Context) (*nativeActiveProtection, error)) (*nativeActiveProtection, error) {
	if ctx == nil || capture == nil {
		return nil, errors.New("active protection requires complete independent observation")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	first, err := capture(ctx)
	if err != nil {
		return nil, err
	}
	if !first.valid() {
		return nil, errors.New("active protection observation is incomplete")
	}
	original := *first
	second, err := capture(ctx)
	if err != nil {
		return nil, err
	}
	if !second.valid() || original != *second {
		return nil, errors.New("active protection changed during independent capture")
	}
	return second, ctx.Err()
}

func captureNativeActiveProtection(ctx context.Context, backend string, ha bool, nft func(context.Context) (string, error)) (*nativeActiveProtection, error) {
	before, err := captureNativeInactiveKernel(ctx)
	if err != nil {
		return nil, err
	}
	host := nativeOpenRCObserver{root: "/", uid: 0, gid: 0}
	var core apkNativeProcess
	observeCore := func(reader *nativeOpenRCRead) (string, error) {
		identity, err := observeNativeOpenRCCore(reader)
		if err != nil {
			return "", err
		}
		pid, err := strconv.Atoi(strings.SplitN(identity, ":", 2)[0])
		if err != nil {
			return "", err
		}
		observed, err := observeAPKNativeProcess(ctx, pid)
		if err != nil {
			return "", err
		}
		if core.PID != 0 && core != observed {
			return "", errors.New("active core changed during protection capture")
		}
		core = observed
		return identity, nil
	}
	services, proofs, err := captureActivationOpenRC(ctx, backend, host, observeCore, observeActivationCronie)
	if err != nil {
		return nil, err
	}
	activeCore, activeFirewall := false, false
	for _, service := range services.Services {
		if service.Name == "syswarden-core" {
			activeCore = service.Load == "loaded" && service.Active == "active" && service.Enabled == "enabled"
		}
		if service.Name == "syswarden-firewall" {
			activeFirewall = service.Load == "loaded" && service.Active == "active" && service.Enabled == "enabled"
		}
	}
	if !activeCore || !activeFirewall || core.PID == 0 {
		return nil, errors.New("active preservation requires the existing enabled core and firewall services")
	}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		return nil, err
	}
	reader := &nativeOpenRCRead{host: host, root: root, proofs: proofs}
	remaining := nativeOpenRCInventoryLimit
	for _, name := range []string{"etc/init.d", "etc/conf.d", "etc/runlevels", "run/openrc/started", "run/openrc/stopped", "run/openrc/inactive", "etc/cron.d", "etc/crontabs", "etc/periodic", "var/spool/cron", "etc/nftables.d", "etc/wireguard", "etc/ssh/sshd_config.d"} {
		if err := captureNativeActiveTree(ctx, reader, name, 0, &remaining); err != nil {
			return nil, errors.Join(err, root.Close())
		}
	}
	for _, name := range []string{"etc/crontab", "etc/anacrontab", "etc/nftables.nft", "etc/ssh/sshd_config"} {
		if _, err := reader.file(name, 1<<20); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, errors.Join(err, root.Close())
		}
	}
	if err := root.Close(); err != nil {
		return nil, err
	}
	// The complete native database remains in host-snapshot.json and is checked
	// by attestAPKExecutionNativeState. The separately retained process must
	// survive with only the kernel's exact unlink metadata change.
	if _, ok := proofs["lib/apk/db/installed"]; !ok {
		return nil, errors.New("active protection lacks independently checked native provenance")
	}
	delete(proofs, "lib/apk/db/installed")
	delete(proofs, "core-process")
	proof, err := activationOpenRCProofDigest(proofs)
	if err != nil {
		return nil, err
	}
	verifyProvider := func() error {
		confirmed, _, err := captureActivationOpenRC(ctx, backend, host, observeCore, observeActivationCronie)
		if err != nil || !reflect.DeepEqual(confirmed, services) {
			return errors.Join(errors.New("active provider changed during cron verification"), err)
		}
		return nil
	}
	_, cron, err := preflightActivationCron(ctx, services.Scheduler, ha, verifyProvider)
	if err != nil {
		return nil, err
	}
	firewall, err := nft(ctx)
	if err != nil || !validSHA256(firewall) {
		return nil, errors.Join(errors.New("active preservation lacks independent firewall evidence"), err)
	}
	interfaces, err := nativeActiveInterfaces()
	if err != nil {
		return nil, err
	}
	after, err := captureNativeInactiveKernel(ctx)
	if err != nil || !reflect.DeepEqual(before, after) {
		return nil, errors.Join(errors.New("active native kernel context changed"), err)
	}
	state := nativeActiveHostState{nativeActiveProtectionSchema, backend, services.Services, services.Scheduler, proof, cron, firewall, after, interfaces}
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	return &nativeActiveProtection{nativeActiveProtectionSchema, apkTransitionDigest(raw), core}, ctx.Err()
}

// Capture all administrator entries without evaluating their contents or
// following symbolic links. Package mutation may not change their identity,
// bytes, link targets or directory membership.
func captureNativeActiveTree(ctx context.Context, reader *nativeOpenRCRead, name string, depth int, remaining *int) error {
	return captureNativeActiveTreeFiles(ctx, reader, name, depth, remaining, reader.observeTreeFile)
}

func (r *nativeOpenRCRead) observeTreeFile(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := r.file(name, 1<<20)
	return err
}

func captureNativeActiveTreeFiles(ctx context.Context, reader *nativeOpenRCRead, name string, depth int, remaining *int, file func(context.Context, string) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if depth > 8 || *remaining <= 0 {
		return errors.New("active protection inventory exceeds its bound")
	}
	*remaining--
	entries, err := reader.entries(name)
	if errors.Is(err, fs.ErrNotExist) {
		return reader.absent(name)
	}
	if err != nil {
		return err
	}
	var names []string
	for _, entry := range entries {
		if *remaining <= 0 {
			return errors.New("active protection inventory exceeds its bound")
		}
		*remaining--
		child := path.Join(name, entry.Name())
		names = append(names, entry.Name())
		if entry.IsDir() {
			if err := captureNativeActiveTreeFiles(ctx, reader, child, depth+1, remaining, file); err != nil {
				return err
			}
		} else if entry.Type()&os.ModeSymlink != 0 {
			target, err := reader.root.Readlink(child)
			if err != nil || target == "" {
				return errors.Join(errors.New("active protection link target is unavailable"), err)
			}
			if _, err := reader.link(child, target); err != nil {
				return err
			}
		} else if err := file(ctx, child); err != nil {
			return err
		}
	}
	sort.Strings(names)
	reader.proofs[name+"/membership"] = nativeOpenRCProof{content: strings.Join(names, "\n")}
	return ctx.Err()
}

func nativeActiveInterfaces() ([]activationHostInterface, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	if len(interfaces) > 4096 {
		return nil, errors.New("active interface inventory exceeds its bound")
	}
	var entries []activationHostInterface
	for _, current := range interfaces {
		addresses, err := current.Addrs()
		if err != nil {
			return nil, err
		}
		if len(addresses) > 4096 {
			return nil, errors.New("active interface address inventory exceeds its bound")
		}
		entry := activationHostInterface{Index: current.Index, Name: current.Name, Flags: uint(current.Flags), Hardware: current.HardwareAddr.String()}
		for _, address := range addresses {
			entry.Addresses = append(entry.Addresses, address.String())
		}
		sort.Strings(entry.Addresses)
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Index < entries[j].Index })
	return entries, nil
}
