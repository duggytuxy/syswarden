//go:build linux

package sshpolicy

import "context"

type sshLiveAccessConfigs map[string]string

// Capture only the live per-context output from the existing guarded
// comparison with the sealed publication or restored original. A global
// default cannot substitute for an administrator context.
func (live sshLiveAccessConfigs) capture(run sshParserRun) sshParserRun {
	return func(ctx context.Context, image *parserImage, mode, access string) ([]byte, error) {
		out, err := run(ctx, image, mode, access)
		if err == nil && image == nil && mode == "effective" && access != "" {
			digest := digestBytes(out)
			if previous, ok := live[access]; ok && previous != digest {
				return nil, ErrInventoryChanged
			}
			live[access] = digest
		}
		return out, err
	}
}

// Repeating the global listener check cannot detect a change limited to
// a Match block. Recheck each declared context after observing the endpoints
// and before leaving the existing publication guard. Keep only the digests.
func (live sshLiveAccessConfigs) recheck(ctx context.Context, contexts []accessContext, run sshParserRun, guard func() error) error {
	for _, access := range contexts {
		arg := access.sshdArgument()
		output, err := sshRollbackParserCall(ctx, run, guard, nil, "effective", arg)
		if err != nil {
			return err
		}
		if live[arg] != digestBytes(output) {
			return ErrInventoryChanged
		}
	}
	return guard()
}
