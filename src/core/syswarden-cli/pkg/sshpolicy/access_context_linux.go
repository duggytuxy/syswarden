//go:build linux

package sshpolicy

import "context"

type sshLiveAccessSample struct {
	argument string
	digest   string
}

type sshLiveAccessConfigs map[string]sshLiveAccessSample

// Capture only the live per-context output from the existing guarded
// comparison with the sealed publication or restored original. A global
// default cannot substitute for an administrator context.
func (live sshLiveAccessConfigs) capture(run sshParserRun) sshParserRun {
	return func(ctx context.Context, image *parserImage, mode, access string) ([]byte, error) {
		out, err := run(ctx, image, mode, access)
		if err == nil && image == nil && mode == "effective" && access != "" {
			digest := digestBytes(out)
			if previous, ok := live[access]; ok && previous.digest != digest {
				return nil, ErrInventoryChanged
			}
			live[access] = sshLiveAccessSample{argument: access, digest: digest}
		}
		return out, err
	}
}

// Repeating the global listener check cannot detect a change limited to
// a Match block. Recheck each declared context after observing the endpoints
// and before leaving the existing publication guard. Replay only arguments captured
// during that comparison. Never retain the raw parser output.
func (live sshLiveAccessConfigs) recheck(ctx context.Context, contexts []accessContext, run sshParserRun, guard func() error) error {
	for _, access := range contexts {
		sample, ok := live[access.sshdArgument()]
		if !ok {
			return ErrInventoryChanged
		}
		output, err := sshRollbackParserCall(ctx, run, guard, nil, "effective", sample.argument)
		if err != nil {
			return err
		}
		if sample.digest != digestBytes(output) {
			return ErrInventoryChanged
		}
	}
	return guard()
}
