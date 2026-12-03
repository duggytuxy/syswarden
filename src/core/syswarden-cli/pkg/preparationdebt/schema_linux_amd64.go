//go:build linux && amd64

// Package preparationdebt inspects immutable preparation retirement evidence.
// Its records are data only. No record, checksum or successful inspection can
// construct a live supervisor, approve an effect or restore executable modes.
package preparationdebt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"syscall"
)

const (
	ActiveRoot      = "/var/backups/syswarden-apk-removal-preparation-v1"
	CatalogRoot     = "/var/backups/syswarden-apk-removal-retirements-v1"
	CatalogSchema   = "syswarden-apk-preparation-retirement-catalog/v1"
	IntentSchema    = "syswarden-apk-preparation-retirement-intent/v1"
	CommitSchema    = "syswarden-apk-preparation-retirement-commit/v1"
	HeadSchema      = "syswarden-apk-preparation-retirement-head/v1"
	MaximumEntries  = 16
	MaximumReceipts = 64
	RecordLimit     = 128 << 10
	HeadLimit       = 64 << 10
)

// Identity includes the exact physical metadata used by the original store.
type Identity struct {
	Device      uint64 `json:"device"`
	Inode       uint64 `json:"inode"`
	Mode        uint32 `json:"mode"`
	UID         uint32 `json:"uid"`
	GID         uint32 `json:"gid"`
	Links       uint64 `json:"links"`
	Size        int64  `json:"size"`
	ModifiedSec int64  `json:"modified_sec"`
	ModifiedNS  int64  `json:"modified_ns"`
	ChangedSec  int64  `json:"changed_sec"`
	ChangedNS   int64  `json:"changed_ns"`
}

// DirectoryAnchor omits mutable directory membership metadata. Readers retain
// and compare the full current directory tuple throughout each inspection.
type DirectoryAnchor struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
}

type Catalog struct {
	Schema           string          `json:"schema"`
	Capacity         int             `json:"capacity"`
	Directory        DirectoryAnchor `json:"directory"`
	FirstTransaction string          `json:"first_transaction"`
}

type Object struct {
	Path     string   `json:"path"`
	Identity Identity `json:"identity"`
	SHA256   string   `json:"sha256"`
}

type Intent struct {
	PrefixCount           int      `json:"prefix_count,omitempty"`
	Schema                string   `json:"schema"`
	CatalogSHA256         string   `json:"catalog_sha256"`
	Entry                 uint64   `json:"entry"`
	PreviousCommitSHA256  string   `json:"previous_commit_sha256"`
	Transaction           string   `json:"transaction"`
	Archive               string   `json:"archive"`
	SourceRoot            Identity `json:"source_root"`
	HeadSHA256            string   `json:"head_sha256"`
	TerminalReceiptSHA256 string   `json:"terminal_receipt_sha256"`
	ScopeSHA256           string   `json:"scope_sha256"`
	Objects               []Object `json:"objects"`
}

type Commit struct {
	Schema                string   `json:"schema"`
	Entry                 uint64   `json:"entry"`
	IntentSHA256          string   `json:"intent_sha256"`
	ArchiveRoot           Identity `json:"archive_root"`
	Outcome               string   `json:"outcome"`
	TerminalReceiptSHA256 string   `json:"terminal_receipt_sha256"`
	NativeResume          bool     `json:"native_resume"`
	PackageErase          bool     `json:"package_erase"`
	HookAcknowledgment    bool     `json:"hook_acknowledgment"`
}

type Head struct {
	Schema         string `json:"schema"`
	Sequence       uint64 `json:"sequence"`
	Entry          uint64 `json:"entry"`
	Operation      string `json:"operation"`
	PreviousSHA256 string `json:"previous_sha256"`
	RecordSHA256   string `json:"record_sha256"`
}

// CanonicalBytes is a serialization helper, never an authority issuer.
func CanonicalBytes(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	return append(raw, '\n'), err
}

func Digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func EntryName(sequence uint64) string { return fmt.Sprintf("entry-%06d", sequence) }

func physical(st *syscall.Stat_t) Identity {
	return Identity{st.Dev, st.Ino, st.Mode, st.Uid, st.Gid, st.Nlink, st.Size,
		st.Mtim.Sec, st.Mtim.Nsec, st.Ctim.Sec, st.Ctim.Nsec}
}

func anchor(id Identity) DirectoryAnchor {
	return DirectoryAnchor{id.Device, id.Inode, id.Mode, id.UID, id.GID}
}
