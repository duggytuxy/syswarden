package v5

import (
	"bytes"
	"testing"
)

func TestBarracudaFramesContractSeparatesLocksAndDenials(t *testing.T) {
	valid := BarracudaFrames{Schema: BarracudaFramesSchema, Frames: 256, Duplicates: 1, IPv4: 128, IPv6: 127, Denials: 254, LockedDenials: 254, OtherLocks: 1, Clients: 2}
	raw, err := EncodeBarracudaFrames(valid)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeBarracudaFrames(raw); err != nil || got != valid {
		t.Fatal(got, err)
	}
	for _, change := range []func(*BarracudaFrames){
		func(v *BarracudaFrames) { v.Schema = "" },
		func(v *BarracudaFrames) { v.Frames++; v.Duplicates++ },
		func(v *BarracudaFrames) { v.IPv4-- },
		func(v *BarracudaFrames) { v.IPv6 = -1 },
		func(v *BarracudaFrames) { v.Duplicates = 256; v.IPv4 = 0; v.IPv6 = 0 },
		func(v *BarracudaFrames) { v.Clients = 1 },
		func(v *BarracudaFrames) { v.LockedDenials = 0 },
		func(v *BarracudaFrames) { v.Clients = 0 },
		func(v *BarracudaFrames) { v.Clients = 255 },
		func(v *BarracudaFrames) { v.OtherLocks++ },
		func(v *BarracudaFrames) { v.Denials-- },
	} {
		bad := valid
		change(&bad)
		if data, err := EncodeBarracudaFrames(bad); err == nil || data != nil {
			t.Fatal("accepted inconsistent totals", bad)
		}
	}
	for _, bad := range [][]byte{raw[:len(raw)-1], append(bytes.Clone(raw), '\n'), bytes.Replace(raw, []byte("{"), []byte("{\"frames\":256,"), 1), bytes.Replace(raw, []byte("{"), []byte("{\"extra\":0,"), 1), bytes.Repeat([]byte(" "), 513)} {
		if got, err := DecodeBarracudaFrames(bad); err == nil || got != (BarracudaFrames{}) {
			t.Fatal("noncanonical report")
		}
	}
}
