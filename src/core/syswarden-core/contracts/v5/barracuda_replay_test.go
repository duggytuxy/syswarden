package v5

import (
	"strings"
	"testing"
)

func TestBarracudaReplayContract(t *testing.T) {
	full := BarracudaReplay{Schema: BarracudaReplaySchema, Windows: 8, Deliveries: 4096, Unique: 4096, Denials: 4096, LockReports: 4096, Clients: 2048, Returning: 2048}
	one := BarracudaReplay{Schema: BarracudaReplaySchema, Windows: 8, Deliveries: 4096, Unique: 1, LocalRepeats: 4088, PriorRepeats: 7}
	for _, r := range []BarracudaReplay{full, one} {
		data, err := EncodeBarracudaReplay(r)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecodeBarracudaReplay(data); err != nil || got != r {
			t.Fatal("did not preserve bounded counters")
		}
		for _, bad := range []string{string(data[:len(data)-1]), string(data) + "\n", strings.Replace(string(data), "{", "{\"windows\":8,", 1),
			strings.Replace(string(data), "{", "{\"extra\":0,", 1), strings.Replace(string(data), "\"windows\":8,", "", 1),
			strings.Replace(string(data), "\"windows\"", "\"Windows\"", 1), strings.Repeat(" ", 513)} {
			if got, err := DecodeBarracudaReplay([]byte(bad)); err == nil || got != (BarracudaReplay{}) {
				t.Fatal("accepted noncanonical report")
			}
		}
	}
	for _, change := range []func(*BarracudaReplay){
		func(r *BarracudaReplay) { r.Schema = "" }, func(r *BarracudaReplay) { r.Windows = 9 },
		func(r *BarracudaReplay) { r.Deliveries++ }, func(r *BarracudaReplay) { r.LocalRepeats-- },
		func(r *BarracudaReplay) { r.Clients = 0 }, func(r *BarracudaReplay) { r.Clients++ },
		func(r *BarracudaReplay) { r.Denials-- }, func(r *BarracudaReplay) { r.Unique-- },
		func(r *BarracudaReplay) { r.Returning++ }, func(r *BarracudaReplay) { r.Returning = -1 },
		func(r *BarracudaReplay) { *r = one; r.PriorRepeats--; r.LocalRepeats++ },
		func(r *BarracudaReplay) { *r = one; r.PriorRepeats++; r.LocalRepeats-- },
	} {
		bad := full
		change(&bad)
		if wire, err := EncodeBarracudaReplay(bad); err == nil || wire != nil {
			t.Fatal("encoded impossible totals", bad)
		}
	}
}
