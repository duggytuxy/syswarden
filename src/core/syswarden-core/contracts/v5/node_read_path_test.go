package v5

import (
	"math"
	"strconv"
	"strings"
	"testing"
)

func TestRegistryReadPathChecksEveryLink(t *testing.T) {
	_, first, _, _ := continuityFixture(t)
	extend := func(prev NodeRegistryCheckpoint) NodeRegistryCheckpoint {
		t.Helper()
		n, _ := strconv.ParseUint(prev.Sequence, 10, 64)
		next := prev
		next.Sequence = strconv.FormatUint(n+1, 10)
		next.CheckpointID = "item." + next.Sequence
		next.PreviousSHA256 = checkpointRef(t, prev).SHA256
		return next
	}
	items := []NodeRegistryCheckpoint{first}
	for range MaxRegistryIntermediates + 2 {
		items = append(items, extend(items[len(items)-1]))
	}
	for i := 1; i < len(items); i++ {
		err := CheckNodeRegistryReadPath(first, items[1:i], items[i])
		if (err == nil) != (i <= MaxRegistryIntermediates+1) {
			t.Fatalf("path length %d: %v", i, err)
		}
	}
	reject := func(a NodeRegistryCheckpoint, path []NodeRegistryCheckpoint, b NodeRegistryCheckpoint) {
		t.Helper()
		if CheckNodeRegistryReadPath(a, path, b) == nil {
			t.Fatal("unverified path")
		}
	}
	reject(first, nil, first)
	reject(first, nil, items[2])
	reject(first, []NodeRegistryCheckpoint{items[2], items[1]}, items[3])
	for _, change := range []func(*NodeRegistryCheckpoint){
		func(c *NodeRegistryCheckpoint) { c.State = "disabled" },
		func(c *NodeRegistryCheckpoint) { c.LineageID = "foreign" },
		func(c *NodeRegistryCheckpoint) { c.AuthorityID = "foreign" },
		func(c *NodeRegistryCheckpoint) { c.CheckpointID = first.CheckpointID },
		func(c *NodeRegistryCheckpoint) { c.PreviousSHA256 = strings.Repeat("a", 64) },
		func(c *NodeRegistryCheckpoint) { c.Sequence = "3" },
	} {
		mid := items[1]
		change(&mid)
		// The successor commits to the changed intermediate itself.
		reject(first, []NodeRegistryCheckpoint{mid}, extend(mid))
	}
	last := items[3]
	last.CheckpointID = items[2].CheckpointID
	reject(first, items[1:3], last)
	mid := items[1]
	mid.Sequence = "02"
	reject(first, []NodeRegistryCheckpoint{mid}, items[2])
	tail := items[3]
	tail.Sequence = strconv.FormatUint(math.MaxUint64, 10)
	reject(tail, nil, first)
}

func TestRegistryReadPathAgreesWithApprovedSteps(t *testing.T) {
	g, first, initial, authority := continuityFixture(t)
	second, middle := continuityNext(t, first, initial, initial.Members())
	third, final := continuityNext(t, second, middle, middle.Members())
	// The writer only requires adjacent IDs to differ. The exact predecessor
	// digest and consecutive sequence distinguish nonadjacent uses of one ID.
	third.CheckpointID = first.CheckpointID
	next := checkpointRef(t, second)
	if err := CheckNodeRegistryAdvance(g, first, initial, second, middle, authority, next); err != nil {
		t.Fatal(err)
	}
	authority.Checkpoint = next
	if err := CheckNodeRegistryAdvance(g, second, middle, third, final, authority, checkpointRef(t, third)); err != nil {
		t.Fatal(err)
	}
	if CheckNodeRegistryReadPath(first, nil, second) != nil || CheckNodeRegistryReadPath(second, nil, third) != nil ||
		CheckNodeRegistryReadPath(first, []NodeRegistryCheckpoint{second}, third) != nil {
		t.Fatal("reader refused approved transitions")
	}
}
