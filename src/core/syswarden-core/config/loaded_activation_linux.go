//go:build linux

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/spf13/viper"
)

// LoadedActivation identifies the exact approved input inventory consumed by
// this process. It attests configuration consumption, not all worker health or
// the effective policy of another daemon such as OpenSSH.
type LoadedActivation struct {
	CoreExecutableSHA256 string `json:"core_executable_sha256,omitempty"`
	Schema               string `json:"schema"`
	ApprovalSHA256       string `json:"approval_sha256"`
	PolicySHA256         string `json:"policy_sha256"`
	HostSHA256           string `json:"host_sha256"`
	SettingsSHA256       string `json:"settings_sha256"`
}

// Protected by loadMu. Inspection-only loading never establishes this value.
var loadedActivation *LoadedActivation

func recordLoadedActivation(approval *coreActivationApproval) error {
	if approval.record.CoreExecutableSHA256 != "" {
		actual, err := runningCoreExecutableSHA256(approval.file.UID)
		if err != nil || actual != approval.record.CoreExecutableSHA256 {
			return errors.New("running core executable is not the explicitly approved candidate")
		}
	}
	raw, err := json.Marshal(viper.AllSettings())
	if err != nil {
		return err
	}
	loadedActivation = &LoadedActivation{
		Schema:               "syswarden-core-loaded-policy-v2",
		CoreExecutableSHA256: approval.record.CoreExecutableSHA256,
		ApprovalSHA256:       activationDigest(approval.raw),
		PolicySHA256:         approval.record.PolicySHA256,
		HostSHA256:           approval.record.HostSHA256,
		SettingsSHA256:       activationDigest(raw),
	}
	return nil
}

// LoadedActivationPolicy returns a copy of successful production consumption.
// It never rereads current disk configuration as a substitute for loaded bytes.
// A later failed load or changed in-memory setting invalidates the evidence.
func LoadedActivationPolicy() (LoadedActivation, error) {
	loadMu.Lock()
	defer loadMu.Unlock()
	if loadedActivation == nil {
		return LoadedActivation{}, errors.New("approved runtime configuration has not been consumed")
	}
	raw, err := json.Marshal(viper.AllSettings())
	if err != nil || activationDigest(raw) != loadedActivation.SettingsSHA256 {
		return LoadedActivation{}, errors.New("loaded runtime configuration changed after consumption")
	}
	return *loadedActivation, nil
}

// RequireExecutableBoundActivation runs before any daemon startup effect.
// Historical v1 approval remains readable for preservation and recovery, but
// never supplies implicit permission to start this replacement executable.
func RequireExecutableBoundActivation() error {
	policy, err := LoadedActivationPolicy()
	if err != nil || !activationHex(policy.CoreExecutableSHA256) {
		return errors.New("runtime activation requires an explicitly reviewed executable-bound approval")
	}
	actual, err := runningCoreExecutableSHA256(0)
	if err != nil || actual != policy.CoreExecutableSHA256 {
		return errors.New("running executable changed from its activation approval")
	}
	return nil
}

func runningCoreExecutableSHA256(uid uint32) (_ string, result error) {
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return "", err
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	before, err := file.Stat()
	if err != nil {
		return "", err
	}
	st, ok := before.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid || !before.Mode().IsRegular() || before.Mode().Perm()&0022 != 0 || before.Mode().Perm()&0111 == 0 || before.Size() <= 0 || before.Size() > 512<<20 {
		return "", errors.New("running executable metadata is unsafe")
	}
	hash := sha256.New()
	size, err := io.Copy(hash, io.LimitReader(file, (512<<20)+1))
	if err != nil || size != before.Size() {
		return "", errors.New("running executable is incomplete or changed")
	}
	after, err := file.Stat()
	if err != nil {
		return "", err
	}
	current, ok := after.Sys().(*syscall.Stat_t)
	if !ok || !os.SameFile(before, after) || st.Mode != current.Mode || st.Uid != current.Uid || st.Gid != current.Gid || st.Nlink != current.Nlink || st.Size != current.Size || st.Mtim != current.Mtim || st.Ctim != current.Ctim {
		return "", errors.New("running executable changed during inspection")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}
