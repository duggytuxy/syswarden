package cloudflare

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/netip"

	"syswarden-core/config"
	v5 "syswarden-core/contracts/v5"
)

const (
	maxReplayBytes = v5.MaxCloudflareExports*(maxBytes+1) - 1
	maxReplayWire  = maxReplayBytes + 4096
)

// readBundle accepts plain NDJSON exports or one complete gzip member.
// Bound both representations. Never parse a prefix if a checksum, a final
// read or the transport framing fails.
func readBundle(input io.Reader) ([]byte, error) {
	wire, err := io.ReadAll(io.LimitReader(input, maxReplayWire+1))
	if err != nil || len(wire) > maxReplayWire {
		return nil, errInput
	}
	if !bytes.HasPrefix(wire, []byte{0x1f, 0x8b}) {
		if len(wire) > maxReplayBytes {
			return nil, errInput
		}
		return wire, nil
	}
	source := bytes.NewReader(wire)
	reader, err := gzip.NewReader(source)
	if err != nil {
		return nil, errInput
	}
	reader.Multistream(false)
	raw, err := io.ReadAll(io.LimitReader(reader, maxReplayBytes+1))
	closed := reader.Close()
	if err != nil || closed != nil || len(raw) > maxReplayBytes || source.Len() != 0 {
		return nil, errInput
	}
	return raw, nil
}

// Replay combines two to eight finite exports for one approved site. A
// single blank line separates exports. The last row requires its own LF.
func Replay(input io.Reader, scope config.CloudflareConfig) (v5.CloudflareReplay, error) {
	batches, err := readExports(input, scope)
	if err != nil {
		return v5.CloudflareReplay{}, err
	}
	return replay(batches)
}

func readExports(input io.Reader, scope config.CloudflareConfig) ([]Batch, error) {
	if input == nil || !scope.ObservationSelected() {
		return nil, errInput
	}
	raw, err := readBundle(input)
	if err != nil || !bytes.HasSuffix(raw, []byte{'\n'}) {
		return nil, errInput
	}
	var batches []Batch
	for len(raw) > 0 {
		if len(batches) == v5.MaxCloudflareExports {
			return nil, errInput
		}
		end := bytes.Index(raw, []byte("\n\n"))
		size := len(raw)
		if end >= 0 {
			size = end + 1
			if size+1 == len(raw) {
				return nil, errInput
			}
		}
		b, err := Read(bytes.NewReader(raw[:size]), scope)
		if err != nil {
			return nil, errInput
		}
		batches = append(batches, b)
		raw = raw[size:]
		if end >= 0 {
			raw = raw[1:]
		}
	}
	if len(batches) < 2 {
		return nil, errInput
	}
	return batches, nil
}

func replay(batches []Batch) (v5.CloudflareReplay, error) {
	if len(batches) < 2 || len(batches) > v5.MaxCloudflareExports {
		return v5.CloudflareReplay{}, errInput
	}
	groups, _, unique, err := buildGroups(batches)
	if err != nil {
		return v5.CloudflareReplay{}, errInput
	}
	r := v5.CloudflareReplay{Schema: v5.CloudflareReplaySchema, Exports: len(batches), Groups: len(groups), Unique: unique}
	for _, b := range batches {
		r.Deliveries += b.deliveries
		r.Within += b.deliveries - len(b.rows)
	}
	r.Prior = r.Deliveries - r.Within - r.Unique
	blocked := make(map[netip.Addr][]event)
	for key, g := range groups {
		switch {
		case g.collision:
			r.Ambiguous++
		case !g.positions[0]:
			r.Missing++
		case !g.contiguous():
			r.Gaps++
		case g.blocked:
			r.Blocks++
			blocked[key.client] = append(blocked[key.client], event{ray: key.ray, at: key.at})
		default:
			r.Other++
		}
	}
	r.Clients = len(blocked)
	for _, events := range blocked {
		if hasRepeat(events) {
			r.Repeated++
		}
	}
	return r, nil
}

// VerifyReplay requires an independently approved range, including the two
// outer anchors. This prevents a shorter but internally continuous history
// from being mistaken for the requested interval.
func VerifyReplay(report []byte, start, end v5.JournalCheckpointAnchor, windows ...ChainWindow) error {
	expected, err := v5.DecodeCloudflareReplay(report)
	if err != nil || len(windows) != expected.Exports || windows[0].Pins.Context.Anchor != start ||
		windows[len(windows)-1].Pins.Expected != end || verifyWindows(windows) != nil {
		return errInput
	}
	batches := make([]Batch, len(windows))
	for i, w := range windows {
		batches[i] = w.Batch
	}
	got, err := replay(batches)
	if err != nil || got != expected {
		return errInput
	}
	return nil
}
