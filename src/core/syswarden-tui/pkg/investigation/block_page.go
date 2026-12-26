package investigation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const MaxBlockPageBytes = 8192

type blockPage struct {
	Schema                string
	Until                 int64
	Investigation, Detail json.RawMessage
}

// BlockPageText renders one private paired selection. Treat the trusted
// page digest and the independently selected detail as separate inputs.
// Neither document may be used on its own if the pair fails validation.
func BlockPageText(raw []byte, expected [32]byte, scope, selection string, revision uint64, now time.Time) (string, error) {
	var p blockPage
	if len(raw) == 0 || len(raw) > MaxBlockPageBytes || expected == [32]byte{} || sha256.Sum256(raw) != expected ||
		!pin(selection) || json.Unmarshal(raw, &p) != nil || p.Schema != "syswarden.block-page.v1" ||
		len(p.Investigation) > 4096 || now.Unix() >= p.Until {
		return "", ErrFrame
	}
	canonical, err := json.Marshal(p)
	detail := sha256.Sum256(p.Detail)
	if err != nil || !bytes.Equal(canonical, raw) || hex.EncodeToString(detail[:]) != selection {
		return "", ErrFrame
	}
	var v View
	if v.Replace(p.Investigation, sha256.Sum256(p.Investigation), scope, now) != nil || v.revision != revision || len(v.snapshot.Rows) != 1 {
		return "", ErrFrame
	}
	v.Key("enter")
	if v.AttachBlock(p.Detail, detail, now) != nil || v.block.Until != p.Until {
		return "", ErrFrame
	}
	v.Key("b")
	if !v.showBlock {
		return "", ErrFrame
	}
	return v.Render(80, 24, now) + "\n", nil
}
