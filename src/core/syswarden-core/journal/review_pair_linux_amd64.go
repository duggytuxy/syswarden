package journal

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"syscall"
	"time"

	contracts "syswarden-core/contracts/v5"
)

// ComparePairSchema grants one ordered comparison across a rotation.
// Two independent single-receipt grants do not authorize a relationship.
const ComparePairSchema = "syswarden.journal-compare-pair.v1"

// ExportPairSchema authorizes delivery of both original receipts.
const ExportPairSchema = "syswarden.journal-review-pair.v1"

// ComparePairGrant requires the launcher to pin both historical publications,
// their signers and the full shared checkpoint anchor outside the directory.
// Sealed inputs alone do not authenticate the launcher.
type ComparePairGrant struct {
	Schema        string
	Device, Inode uint64
	From, Until   int64
	Publications  [2]RetainedSegment
}

func (g *ComparePairGrant) decode(wire []byte, dir syscall.Stat_t, schema string) bool {
	if json.Unmarshal(wire, g) != nil || g.Schema != schema ||
		g.Device != dir.Dev || g.Inode != dir.Ino || g.From <= 0 || g.Until <= g.From || g.Until-g.From > 60 {
		return false
	}
	earlier, later := g.Publications[0], g.Publications[1]
	if earlier.Name == later.Name || earlier.Trust.ExpectedNext != later.Trust.Source.Anchor {
		return false
	}
	// In particular, encoding/json otherwise discards excess array items.
	canonical, err := json.Marshal(g)
	return err == nil && bytes.Equal(canonical, wire)
}

type pairInputs struct {
	files  [4]*os.File
	stamps [4]syscall.Stat_t
}

func (p *pairInputs) check(initial bool) bool {
	for i, file := range p.files {
		if i >= 2 && p.files[2] == nil && p.files[3] == nil {
			break
		}
		if file == nil {
			return false
		}
		st, ok := reviewInput(file, i == 0)
		if !ok || (i >= 2 && st.Size > contracts.MaxJournalExportBytes) || (!initial && st != p.stamps[i]) {
			return false
		}
		p.stamps[i] = st
	}
	return true
}

func (p *pairInputs) read(i int) []byte {
	size := p.stamps[i].Size
	data := make([]byte, size+1)
	n, err := p.files[i].ReadAt(data, 0)
	if err != io.EOF || int64(n) != size {
		return nil
	}
	return data[:n]
}

// ComparePublicationPair returns one result for two canonical receipts in
// order. It never writes to the journal, publishes a receipt, repairs a
// pending checkpoint or returns a partial match. The caller owns the files.
func ComparePublicationPair(directory, grant, earlier, later *os.File, now func() time.Time) bool {
	if earlier == nil || later == nil {
		return false
	}
	return reviewPair(directory, grant, earlier, later, nil, now)
}

// ExportPublicationPair releases both authenticated records in one pipe
// write after a final recheck. The caller owns all descriptors. A separate
// export grant must authorize the pair, including its ordering.
func ExportPublicationPair(directory, grant, output *os.File, now func() time.Time) bool {
	if output == nil {
		return false
	}
	return reviewPair(directory, grant, nil, nil, output, now)
}

func reviewPair(directory, grant, earlier, later, output *os.File, now func() time.Time) bool {
	schema := ComparePairSchema
	var channel syscall.Stat_t
	if output != nil {
		schema = ExportPairSchema
		var ok bool
		if channel, ok = reviewPipe(output); !ok {
			return false
		}
	}
	inputs := pairInputs{files: [4]*os.File{directory, grant, earlier, later}}
	if now == nil || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() || !inputs.check(true) {
		return false
	}
	var g ComparePairGrant
	if !g.decode(inputs.read(1), inputs.stamps[0], schema) {
		return false
	}
	sampled := time.Now()
	start := now().UTC()
	if start.Unix() < g.From || start.Unix() >= g.Until {
		return false
	}
	lease, err := openDirectory(directory)
	if err != nil {
		return false
	}
	defer func() { _ = lease.Close() }()
	files, err := observeSuffix(lease, g.Publications[:])
	if err != nil {
		return false
	}
	pair := retainedRead{history: g.Publications[:], files: files,
		windows: make([]PublishedWindow, 2), receipts: make([]contracts.JournalReceipt, 2)}
	if pair.visit(lease, 2, false) != nil {
		return false
	}
	var frame []byte
	if output == nil {
		first := bytes.Equal(inputs.read(2), pair.receipts[0].Bytes())
		second := bytes.Equal(inputs.read(3), pair.receipts[1].Bytes())
		if !first || !second {
			return false
		}
	} else {
		frame, err = contracts.JournalReceiptPair(pair.receipts[0], pair.receipts[1])
		if err != nil {
			return false
		}
	}
	finish := time.Now()
	end := now().UTC()
	if end.Before(start) || end.Unix() >= g.Until || pair.visit(lease, 2, true) != nil {
		return false
	}
	for i, entry := range pair.history {
		if !files[i].Matches(lease, entry.Name) {
			return false
		}
	}
	// A later UTC sample can shorten the remaining elapsed budget. Include
	// time spent obtaining it and rechecking the first publication.
	deadline := time.Unix(g.Until, 0)
	if output != nil {
		if current, ok := reviewPipe(output); !ok || current != channel {
			return false
		}
	}
	if !inputs.check(false) || lease.Close() != nil ||
		time.Since(sampled) >= deadline.Sub(start) || time.Since(finish) >= deadline.Sub(end) {
		return false
	}
	if output == nil {
		return true
	}
	// The Linux pipe atomic write limit exceeds MaxJournalPairBytes.
	n, err := output.Write(frame)
	return err == nil && n == len(frame)
}
