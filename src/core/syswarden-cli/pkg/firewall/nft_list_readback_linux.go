//go:build linux

package firewall

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"
)

// The full JSON carries rule expressions, populations and leases. Some nft
// printers require separate table reads for declaration attributes. Bind those
// observations to one kernel generation, including when recovery reopens the
// applied journal after process exit.
type nftListReadback struct {
	Epoch      nftRemovalEpoch `json:"epoch"`
	Generation uint32          `json:"generation"`
}

var errNFTListReadbackIndeterminate = errors.New("list-only nftables ownership is indeterminate; preserve live policy and the transaction journal for reviewed recovery")

func readNFTListGeneration(ctx context.Context) (*nftListReadback, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	epoch, err := currentNFTRemovalEpoch()
	if err != nil {
		return nil, err
	}
	socket, err := openNFTGenerationSocket()
	if err != nil {
		return nil, err
	}
	defer socket.close()
	generation, err := socket.generation(ctx)
	if err != nil {
		return nil, err
	}
	return &nftListReadback{Epoch: epoch, Generation: generation}, nil
}

func beginNFTListReadback(ctx context.Context, generation *nftPolicyGeneration) (*nftListReadback, error) {
	if generation == nil || generation.PolicyMode != listPolicyVersion {
		return nil, nil
	}
	return readNFTListGeneration(ctx)
}

func (original *nftListReadback) check(ctx context.Context) error {
	if original == nil {
		return nil
	}
	current, err := readNFTListGeneration(ctx)
	if err != nil {
		return fmt.Errorf("%w: read kernel generation: %w", errNFTListReadbackIndeterminate, err)
	}
	if *current != *original {
		return fmt.Errorf("%w: boot, network namespace or kernel generation changed", errNFTListReadbackIndeterminate)
	}
	return nil
}

// A successful apply submits exactly one nftables transaction. If an additional
// change was already committed before the first ruleset read, do not adopt it
// as this writer's baseline. Across generation wrap we cannot prove adjacency.
func (original *nftListReadback) afterApply(ctx context.Context) (*nftListReadback, error) {
	current, err := readNFTListGeneration(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: read applied kernel generation: %w", errNFTListReadbackIndeterminate, err)
	}
	if current.Epoch != original.Epoch || original.Generation == ^uint32(0) || current.Generation != original.Generation+1 {
		return nil, fmt.Errorf("%w: the candidate was not the only kernel transaction since preparation", errNFTListReadbackIndeterminate)
	}
	return current, nil
}

func (journal *nftTransactionJournal) checkListRollback(ctx context.Context) error {
	if journal.ListReadback != nil {
		return journal.ListReadback.check(ctx)
	}
	if len(journal.CandidateOwnership) != 0 {
		receipt, err := decodeNFTPolicyOwnership(journal.CandidateOwnership)
		if err != nil {
			return err
		}
		if receipt.Generation.PolicyMode == listPolicyVersion {
			return fmt.Errorf("%w: pending list-only journal has no kernel generation witness", errNFTListReadbackIndeterminate)
		}
	}
	return nil
}
