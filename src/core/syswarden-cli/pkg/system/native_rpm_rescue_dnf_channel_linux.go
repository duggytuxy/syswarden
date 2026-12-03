//go:build linux

package system

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
)

// Both exchanges require the same original child and a live single-use peer.
// A recorded resolution or a positive VM observation cannot authorize dispatch.
type nativeDNF4StageRequest struct {
	Execution   string                 `json:"execution"`
	Nonce       string                 `json:"nonce"`
	Predecessor string                 `json:"predecessor"`
	Schema      string                 `json:"schema"`
	Selection   nativeRPMDNF4Selection `json:"selection"`
	Stage       string                 `json:"stage"`
}

type nativeDNF4Exchange struct {
	execution   string
	selected    nativeRPMDNF4Selection
	child       apkNativeProcess
	handle      *os.File
	socket      *os.File
	predecessor string
	consumed    bool
}

func (x *nativeDNF4Exchange) validate(raw []byte, stage string) (nativeDNF4StageRequest, error) {
	var request nativeDNF4StageRequest
	if x == nil || x.consumed || len(raw) == 0 || len(raw) > 8192 || !validSHA256(x.execution) {
		return request, errors.New("DNF4 exchange is absent, consumed or not bounded")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&request); err != nil {
		return request, err
	}
	// Python uses sorted keys, ASCII and no trailing newline. Re-encode the
	// original typed data in that format to reject duplicate and trailing data.
	want := x.selected
	if stage == "resolved" {
		want.RPMRows = nil
	}
	canonical, err := json.Marshal(map[string]any{
		"execution": request.Execution, "nonce": request.Nonce, "predecessor": request.Predecessor,
		"schema": request.Schema, "stage": request.Stage,
		"selection": map[string]any{"candidate_archive": request.Selection.CandidateArchive,
			"reason": request.Selection.Reason, "rows": request.Selection.Rows, "rpm_rows": request.Selection.RPMRows, "source_archive": request.Selection.SourceArchive},
	})
	if err != nil || !bytes.Equal(raw, canonical) || request.Schema != "syswarden-dnf4-native-request/v1" || request.Execution != x.execution ||
		!validSHA256(request.Nonce) || request.Nonce == x.predecessor || request.Predecessor != x.predecessor || request.Stage != stage ||
		!reflect.DeepEqual(request.Selection, want) {
		return request, errors.New("DNF4 packet differs from original selection or one-use request")
	}
	if (stage != "resolved" && stage != "pre-transaction") || (stage == "resolved") != (x.predecessor == "") {
		return request, errors.New("DNF4 phase ordering differs")
	}
	return request, nil
}

func (x *nativeDNF4Exchange) read(ctx context.Context, stage string) (_ *apkRemovalDispatchReceived, result error) {
	if x == nil || x.child.PID <= 1 || x.handle == nil || x.socket == nil {
		return nil, errors.New("DNF4 original process and control descriptors are absent")
	}
	// Transfer primitives revalidate the kernel PID identity before and after
	// receipt and check the sender credentials attached to this exact packet.
	p, err := receiveAPKRemovalDispatchPacket(ctx, x.socket, x.child, x.handle, 0)
	if err != nil {
		return nil, err
	}
	if p.credentials.Uid != 0 || p.credentials.Gid != 0 || int(p.credentials.Pid) != x.child.PID {
		return nil, errors.Join(errors.New("unexpected DNF4 sender"), p.Close())
	}
	if _, err := x.validate(p.raw, stage); err != nil {
		return nil, errors.Join(err, p.Close())
	}
	return p, nil
}

// The caller must retain its process, native locks and effects custody until it
// returns. Consume a ready packet once, including after an unsuccessful send.
func (x *nativeDNF4Exchange) respond(ctx context.Context, p *apkRemovalDispatchReceived, stage string,
	revalidate func(context.Context, apkNativeProcess, string) error) error {
	if p == nil || revalidate == nil || x == nil || x.consumed || int(p.credentials.Pid) != x.child.PID || p.credentials.Uid != 0 || p.credentials.Gid != 0 {
		return errors.New("DNF4 response requires retained live native custody")
	}
	req, err := x.validate(p.raw, stage)
	if err != nil {
		return err
	}
	x.consumed = true
	if err := revalidate(ctx, x.child, stage); err != nil {
		return err
	}
	if err := validateAPKRemovalProcessHandle(ctx, x.handle, x.child); err != nil {
		return err
	}
	if err := sendAPKRemovalDispatchPacket(ctx, x.socket, p.raw, nil); err != nil {
		return err
	}
	if stage == "resolved" {
		x.predecessor = req.Nonce
		x.consumed = false
	}
	return nil
}
