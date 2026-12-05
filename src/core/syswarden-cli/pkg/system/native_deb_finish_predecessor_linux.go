//go:build linux

package system

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
)

// dpkg 1.22.22 writes a new status file and hardlinks the immediate predecessor
// as status-old. A second completed dpkg status checkpoint changes that file's
// generation even if it restores the same registrations and byte digests.
type debFinishStatusObject struct {
	Object debFinishGeneration `json:"object"`
	Bytes  int64               `json:"bytes"`
	SHA256 string              `json:"sha256"`
}

func debFinishReadStatus(dir *pinnedServiceDirectory, name string) (debFinishStatusObject, []byte, error) {
	var empty debFinishStatusObject
	if name != "status" && name != "status-old" {
		return empty, nil, errors.New("invalid Debian status object selection")
	}
	file, err := dir.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return empty, nil, err
	}
	defer file.Close()
	before, err := file.Stat()
	if err != nil {
		return empty, nil, err
	}
	id, err := exactRemovalArtifactIdentity(before)
	if err != nil {
		return empty, nil, err
	}
	if !before.Mode().IsRegular() || before.Mode().Perm() != 0644 || !serviceFileOwnedByCurrentUser(before) || id.nlink != 1 || id.size <= 0 || id.size > 64<<20 {
		return empty, nil, errors.New("Debian status file has unexpected metadata")
	}
	gen, err := debFinishFileGeneration(file)
	if err != nil {
		return empty, nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, id.size+1))
	if err != nil {
		return empty, nil, err
	}
	named, err := dir.root.Lstat(name)
	if err != nil {
		return empty, nil, err
	}
	id2, err := exactRemovalArtifactIdentity(named)
	if err != nil || id2 != id || int64(len(raw)) != id.size {
		return empty, nil, errors.Join(errors.New("Debian status object changed during observation"), err)
	}
	h := sha256.Sum256(raw)
	return debFinishStatusObject{gen, id.size, hex.EncodeToString(h[:])}, raw, nil
}

type debFinishCheckpoint struct {
	Status    debFinishStatusObject `json:"original_status"`
	Inventory debFinishInventory    `json:"original_inventory"`
}

func observeDEBFinishCheckpoint(b *debFinishBackend, selected string) (debFinishCheckpoint, error) {
	var empty debFinishCheckpoint
	status, raw, err := debFinishReadStatus(b.parent, "status")
	if err != nil {
		return empty, err
	}
	inv, err := debFinishStatusInventory(raw, selected)
	if err != nil || inv.Version == "" {
		return empty, errors.Join(errors.New("Debian enrollment lacks installed status"), err)
	}
	return debFinishCheckpoint{status, inv}, nil
}

func (before debFinishCheckpoint) terminal(b *debFinishBackend) (debFinishStatusObject, error) {
	var empty debFinishStatusObject
	old, raw, err := debFinishReadStatus(b.parent, "status-old")
	if err != nil || old != before.Status {
		return empty, errors.Join(errors.New("Debian status predecessor differs from the enrolled generation"), err)
	}
	prior, err := debFinishStatusInventory(raw, before.Inventory.Package)
	if err != nil || prior != before.Inventory {
		return empty, errors.Join(errors.New("original Debian predecessor inventory changed"), err)
	}
	current, raw, err := debFinishReadStatus(b.parent, "status")
	if err != nil {
		return empty, err
	}
	if current.Object == old.Object || current.SHA256 == old.SHA256 {
		return empty, errors.New("Debian backend lacks a distinct terminal checkpoint")
	}
	after, err := debFinishStatusInventory(raw, before.Inventory.Package)
	if err != nil {
		return empty, err
	}
	if err = before.Inventory.verifyRetired(after); err != nil {
		return empty, err
	}
	for _, name := range []string{"updates", "info"} {
		dir, err := b.parent.root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		if err != nil {
			return empty, err
		}
		info, err := dir.Stat()
		if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 || !serviceFileOwnedByCurrentUser(info) {
			return empty, errors.Join(errors.New("Debian information directory is unsafe"), err, dir.Close())
		}
		names, readErr := dir.Readdirnames(131073)
		closeErr := dir.Close()
		if readErr != nil && !errors.Is(readErr, io.EOF) || closeErr != nil || len(names) > 131072 {
			return empty, errors.Join(errors.New("Debian information inventory is incomplete"), readErr, closeErr)
		}
		if name == "updates" && len(names) != 0 {
			return empty, errors.New("Debian backend still has pending journal fragments")
		}
		for _, leaf := range names {
			for _, product := range nativeProductPackageNames {
				if leaf == product || strings.HasPrefix(leaf, product+".") || strings.HasPrefix(leaf, product+":") {
					return empty, errors.New("Debian backend retains product control metadata")
				}
			}
		}
	}
	return current, b.named()
}
