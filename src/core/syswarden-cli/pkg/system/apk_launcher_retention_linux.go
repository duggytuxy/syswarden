//go:build linux

package system

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const apkAliasRetentionHeader = "SYSWARDEN_APK_RETAINED_LAUNCHERS_V1"

func apkAliasStatTime(sec, ns int64) string {
	return time.Unix(sec, ns).UTC().Format("2006-01-02 15:04:05.000000000 -0700")
}

func apkAliasStatTuple(id apkTransitionIdentity) string {
	return fmt.Sprintf("%d:%d:%x:%d:%d:%d:%d:%s:%s", id.Device, id.Inode, id.Mode, id.UID, id.GID, id.Links, id.Size,
		apkAliasStatTime(id.ModifiedSec, id.ModifiedNS), apkAliasStatTime(id.ChangedSec, id.ChangedNS))
}

// The shell regenerates these bytes from the post-erase names and retained
// records. An existing decision permits retention only at the two original
// paths. The digest names the complete decision, including the closed origin.
func (h *apkLauncherLifecycleRemoval) nativeAliasRetentionRecord() (string, error) {
	owner := h.execution
	if owner == nil {
		return "", nil
	}
	retained := false
	for _, entry := range owner.record.Aliases {
		retained = retained || entry.Disposition == "retained-administrator"
	}
	if !retained {
		return "", nil
	}
	if h.currentReference.Kind != "execution" || h.reference != h.currentReference || owner.transfer != nil ||
		len(owner.retirement) == 0 || owner.record.Binding.PlanSHA256 != h.reference.PlanSHA256 ||
		apkTransitionDigest(owner.receipt) != h.reference.ReceiptSHA256 {
		return "", errors.New("APK administrator retention lacks original execution retirement")
	}
	if err := h.revalidate(); err != nil {
		return "", err
	}
	if err := h.attestTerminal(); err != nil {
		return "", err
	}
	closed := h.finalization["terminal-closed.json"].SHA256
	if !validSHA256(closed) {
		return "", errors.New("APK administrator retention requires the original terminal closure")
	}
	var out strings.Builder
	fmt.Fprintf(&out, "%s\n%s\n%s\n%s\n%s\n", apkAliasRetentionHeader, h.reference.PlanSHA256, h.reference.ReceiptSHA256, closed, apkTransitionDigest(owner.retirement))
	retired, err := owner.journal.Lstat("launcher-retirement.json")
	if err != nil {
		return "", err
	}
	retiredID, err := apkLauncherIdentity(retired)
	if err != nil {
		return "", err
	}
	for _, id := range []apkTransitionIdentity{h.currentIdentity, h.finalization["execution-plan.json"].Identity, h.finalization["launcher-custody.json"].Identity,
		h.finalization["terminal-closed.json"].Identity, retiredID} {
		fmt.Fprintln(&out, apkAliasStatTuple(id))
	}
	for i, parent := range owner.record.Parents {
		if parent.Path != apkLauncherParents[i] {
			return "", errors.New("APK administrator retention parent differs")
		}
		id := parent.Identity
		fmt.Fprintf(&out, "parent %d:%d:%x:%d:%d\n", id.Device, id.Inode, id.Mode, id.UID, id.GID)
	}
	for i, entry := range owner.record.Aliases {
		if entry.Path != apkLauncherPaths[i] {
			return "", errors.New("APK administrator retention path differs")
		}
		if entry.Disposition != "retained-administrator" {
			// AttestTerminal has just verified every product-created quarantine.
			if entry.Disposition != "product-created" && !entry.Committed.Absent {
				return "", errors.New("APK administrator retention cannot adopt another launcher")
			}
			fmt.Fprintln(&out, "absent")
			continue
		}
		ev := entry.Committed
		if entry.ProductDependency || ev != entry.Original || ev.Absent {
			return "", errors.New("APK administrator launcher has a product dependency or changed identity")
		}
		id := ev.Identity
		content := ev.ContentSHA256
		switch id.Mode & syscall.S_IFMT {
		case syscall.S_IFLNK:
			content = apkTransitionDigest([]byte(ev.LinkTarget))
		case syscall.S_IFREG:
			if !validSHA256(content) {
				return "", errors.New("APK administrator file lacks its content digest")
			}
		default:
			return "", errors.New("unsupported retained APK launcher type")
		}
		fmt.Fprintf(&out, "present %s %s\n", apkAliasStatTuple(id), content)
	}
	return out.String(), nil
}

func (h *apkLauncherLifecycleRemoval) publishNativeAliasRetention() error {
	record, err := h.nativeAliasRetentionRecord()
	if err != nil || record == "" {
		return err
	}
	const private = "var/backups/syswarden-retired-v1"
	if err := h.store.pin(private); err != nil {
		return err
	}
	dir, err := h.store.anchor.Lstat(private)
	if err != nil || !dir.IsDir() || dir.Mode().Perm() != 0700 || !serviceFileOwnedByCurrentUser(dir) {
		return errors.New("APK administrator retention requires the verified private recovery directory")
	}
	name := "apk-launchers-" + h.reference.PlanSHA256 + "-" + h.reference.ReceiptSHA256 + ".retention"
	path := filepath.Join(h.store.host, private, name)
	if err := publishExactRemovalRecordAt(path, record, h.currentIdentity.UID, h.currentIdentity.GID); err != nil {
		return err
	}
	check, err := h.nativeAliasRetentionRecord()
	if err != nil || check != record {
		return errors.Join(errors.New("APK administrator retention changed during publication"), err)
	}
	return nil
}
