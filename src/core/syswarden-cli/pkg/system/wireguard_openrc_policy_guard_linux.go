//go:build linux

package system

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"syswarden-cli/pkg/wireguardstate"
)

// OpenRCWireGuardPolicyHost is read-only, secret-redacted manager evidence.
// Its digest permits exact comparison; it is not a service-start exclusion.
type OpenRCWireGuardPolicyHost struct {
	Schema        string `json:"schema"`
	SHA256        string `json:"sha256"`
	ExistingMutex bool   `json:"existing_mutex"`
}

type openRCPolicyProofImage struct {
	Present              bool
	Mode                 uint32
	UID, GID             uint32
	Device, Inode, NLink uint64
	Size                 int64
	Modified, Changed    syscall.Timespec
	ContentSHA256        string
}

func openRCPolicyProofDigest(proofs map[string]nativeOpenRCProof) (string, error) {
	images := make(map[string]openRCPolicyProofImage, len(proofs))
	for name, proof := range proofs {
		var image openRCPolicyProofImage
		if proof.identity != nil {
			st, ok := proof.identity.Sys().(*syscall.Stat_t)
			if !ok {
				return "", errors.New("OpenRC evidence lacks a native identity")
			}
			image = openRCPolicyProofImage{Present: true, Mode: uint32(proof.identity.Mode()), UID: st.Uid, GID: st.Gid, Device: uint64(st.Dev), Inode: st.Ino, NLink: st.Nlink, Size: st.Size, Modified: st.Mtim, Changed: st.Ctim}
			if proof.identity.IsDir() {
				image.NLink = 0
				image.Size = 0
				image.Modified = syscall.Timespec{}
				image.Changed = syscall.Timespec{}
			}
			sum := sha256.Sum256([]byte(proof.content))
			image.ContentSHA256 = hex.EncodeToString(sum[:])
		}
		images[name] = image
	}
	raw, err := json.Marshal(images)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func openRCPolicyStableInputs(proofs map[string]nativeOpenRCProof) map[string]nativeOpenRCProof {
	result := make(map[string]nativeOpenRCProof, len(proofs))
	for name, proof := range proofs {
		if name == openRCWireGuardMutexDirectory+"/"+ownedOpenRCWireGuardService || name == strings.TrimPrefix(wireguardstate.OpenRCPolicyFencePath, "/") {
			continue
		}
		result[name] = proof
	}
	return result
}

func inspectOpenRCPolicyHost(ctx context.Context, host nativeOpenRCObserver) (view OpenRCWireGuardPolicyHost, proofs map[string]nativeOpenRCProof, marker os.FileInfo, err error) {
	if ctx == nil {
		return view, nil, nil, errors.New("OpenRC policy observation requires a context")
	}
	if err = ctx.Err(); err != nil {
		return
	}
	root, err := os.OpenRoot(host.root)
	if err != nil {
		return view, nil, nil, err
	}
	defer root.Close()
	r := nativeOpenRCRead{host: host, root: root, proofs: map[string]nativeOpenRCProof{}}
	name := openRCWireGuardMutexDirectory + "/" + ownedOpenRCWireGuardService
	marker, directory, readErr := r.entry(name)
	if directory != nil {
		defer directory.Close()
	}
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return view, nil, nil, readErr
	}
	if marker != nil {
		st, ok := marker.Sys().(*syscall.Stat_t)
		if !ok || !marker.Mode().IsRegular() || marker.Mode().Perm() != 0600 || marker.Size() != 0 || st.Uid != host.uid || st.Gid != host.gid || st.Nlink != 1 {
			return view, nil, nil, errors.New("existing OpenRC WireGuard mutex is not an exact empty private native entry")
		}
	}
	fence, err := wireguardstate.InspectOpenRCPolicyFence(host.root, host.uid, host.gid)
	if err != nil {
		return view, nil, nil, err
	}
	var visible *wireguardstate.OpenRCPolicyFenceSnapshot
	if fence.Published {
		visible = &fence
	}
	first, err := captureInactiveOpenRCWireGuardPolicyView(host, nil, visible, marker, true)
	if err != nil {
		return view, nil, nil, err
	}
	second, err := captureInactiveOpenRCWireGuardPolicyView(host, nil, visible, marker, true)
	if err != nil {
		return view, nil, nil, err
	}
	if !sameNativeOpenRCProofs(first, second) {
		return view, nil, nil, errors.New("OpenRC policy observation changed")
	}
	digest, err := openRCPolicyProofDigest(second)
	if err != nil {
		return view, nil, nil, err
	}
	return OpenRCWireGuardPolicyHost{Schema: "syswarden-openrc-wg-policy-host-v1", SHA256: digest, ExistingMutex: marker != nil}, second, marker, ctx.Err()
}

func InspectOpenRCWireGuardPolicyHost(ctx context.Context) (OpenRCWireGuardPolicyHost, error) {
	if err := nativeOpenRCEnvironment(); err != nil {
		return OpenRCWireGuardPolicyHost{}, err
	}
	view, _, _, err := inspectOpenRCPolicyHost(ctx, nativeOpenRCObserver{root: "/", uid: 0, gid: 0})
	return view, err
}

// OpenRCWireGuardPolicyGuard holds the real native service mutex and pins the
// manager inputs. The caller also holds the independent WireGuard mutation lock.
// Persistent start exclusion comes only from the bound published fence.
type OpenRCWireGuardPolicyGuard struct {
	host     nativeOpenRCObserver
	mutex    *openRCWireGuardMutex
	inputs   map[string]nativeOpenRCProof
	source   wireguardstate.OwnedPolicySnapshot
	approval string
	intent   *wireguardstate.Artifact
}

func AcquireOpenRCWireGuardPolicyGuard(ctx context.Context, expected OpenRCWireGuardPolicyHost, source wireguardstate.OwnedPolicySnapshot, approval string) (*OpenRCWireGuardPolicyGuard, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("OpenRC policy exclusion requires root")
	}
	if err := nativeOpenRCEnvironment(); err != nil {
		return nil, err
	}
	return acquireOpenRCPolicyGuard(ctx, nativeOpenRCObserver{root: "/", uid: 0, gid: 0}, expected, source, approval)
}
func acquireOpenRCPolicyGuard(ctx context.Context, host nativeOpenRCObserver, expected OpenRCWireGuardPolicyHost, source wireguardstate.OwnedPolicySnapshot, approval string) (guard *OpenRCWireGuardPolicyGuard, err error) {
	if !validSHA256(approval) {
		return nil, errors.New("OpenRC policy exclusion requires an exact reviewed approval")
	}
	current, proofs, marker, err := inspectOpenRCPolicyHost(ctx, host)
	if err != nil {
		return nil, err
	}
	if current != expected {
		return nil, errors.New("OpenRC policy host changed after review")
	}
	mutex, err := acquireOpenRCWireGuardMutexAt(ctx, host, marker)
	if err != nil {
		return nil, err
	}
	guard = &OpenRCWireGuardPolicyGuard{host: host, mutex: mutex, inputs: openRCPolicyStableInputs(proofs), source: source, approval: approval}
	defer func() {
		if err != nil {
			err = errors.Join(err, guard.Close())
			guard = nil
		}
	}()
	if err = guard.Revalidate(ctx); err != nil {
		return guard, err
	}
	return guard, nil
}
func (g *OpenRCWireGuardPolicyGuard) Revalidate(ctx context.Context) error {
	if g == nil || g.mutex == nil || ctx == nil {
		return errors.New("OpenRC WireGuard policy exclusion is unavailable")
	}
	if err := errors.Join(ctx.Err(), g.mutex.Revalidate(ctx)); err != nil {
		return err
	}
	fence, err := wireguardstate.InspectOpenRCPolicyFence(g.host.root, g.host.uid, g.host.gid)
	if err != nil {
		return err
	}
	if fence.Intent != nil {
		if !fence.BindsOwnedPolicy(g.source, g.approval) {
			return errors.New("OpenRC service fence does not bind the approved source")
		}
		if g.intent != nil && !reflect.DeepEqual(*g.intent, *fence.Intent) {
			return errors.New("OpenRC service fence intent changed")
		}
		if g.intent == nil {
			image := *fence.Intent
			g.intent = &image
		}
	} else if g.intent != nil {
		return errors.New("OpenRC service fence intent disappeared")
	}
	var visible *wireguardstate.OpenRCPolicyFenceSnapshot
	if fence.Published {
		visible = &fence
	}
	current, err := captureInactiveOpenRCWireGuardWithFence(g.host, g.mutex, visible)
	if err != nil {
		return err
	}
	if !sameNativeOpenRCProofs(g.inputs, openRCPolicyStableInputs(current)) {
		return errors.New("OpenRC service inputs changed while the policy guard was held")
	}
	return errors.Join(ctx.Err(), g.mutex.Revalidate(ctx))
}
func (g *OpenRCWireGuardPolicyGuard) Close() error {
	if g == nil || g.mutex == nil {
		return nil
	}
	err := g.mutex.Close()
	g.mutex = nil
	return err
}
