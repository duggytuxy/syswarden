//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"reflect"
	"time"
)

// Pair only units with the same fixed property schema. The command still asks
// for both names, including missing units and aliases. Missing, extra or merged
// output blocks are refused; no absence or alias result is inferred.
func parseSSHSystemdPair(wire []byte, first, second string) (map[string]sshSystemdUnit, error) {
	if len(wire) == 0 || len(wire) > maxSSHSystemdOutput || wire[len(wire)-1] != '\n' {
		return nil, ErrInventoryBounds
	}
	if bytes.HasSuffix(wire, []byte("\n\n")) {
		wire = wire[:len(wire)-1]
	}
	blocks := bytes.Split(wire, []byte("\n\n"))
	if len(blocks) != 2 {
		return nil, ErrInventoryUnsafe
	}
	result := map[string]sshSystemdUnit{}
	for i, name := range []string{first, second} {
		block := append(bytes.TrimSuffix(blocks[i], []byte("\n")), '\n')
		unit, err := parseSSHSystemdUnit(name, block)
		if err != nil {
			return nil, err
		}
		result[name] = unit
	}
	return result, nil
}

// Each boundary still obtains two complete fresh passes, retains the same
// manager endpoint/helper guard, and compares every property. Pairing the fixed
// service and socket queries reduces subprocess overhead without caching state.
func observeSSHBatchedSystemdSnapshot(ctx context.Context, digest string, run sshSystemdRun, recheck func() error) (sshSystemdSnapshot, error) {
	if ctx == nil || run == nil || recheck == nil || !lowerDigest.MatchString(digest) {
		return sshSystemdSnapshot{}, ErrInventoryUnsafe
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	var previous map[string]sshSystemdUnit
	for pass := 0; pass < 2; pass++ {
		units := map[string]sshSystemdUnit{}
		for _, pair := range []struct{ query, first, second string }{{"ssh-services", "ssh.service", "sshd.service"}, {"ssh-sockets", "ssh.socket", "sshd.socket"}} {
			if err := errors.Join(ctx.Err(), recheck()); err != nil {
				return sshSystemdSnapshot{}, err
			}
			wire, runErr := run(ctx, pair.query)
			if err := errors.Join(ctx.Err(), recheck(), runErr); err != nil {
				return sshSystemdSnapshot{}, fmt.Errorf("SSH grouped manager query failed or changed: %w", err)
			}
			found, err := parseSSHSystemdPair(wire, pair.first, pair.second)
			if err != nil {
				return sshSystemdSnapshot{}, err
			}
			for name, unit := range found {
				units[name] = unit
			}
		}
		if _, err := classifySSHSystemd(units, digest); err != nil {
			return sshSystemdSnapshot{}, err
		}
		if previous != nil && !reflect.DeepEqual(previous, units) {
			return sshSystemdSnapshot{}, ErrInventoryChanged
		}
		previous = units
	}
	if err := errors.Join(ctx.Err(), recheck()); err != nil {
		return sshSystemdSnapshot{}, err
	}
	summary, err := classifySSHSystemd(previous, digest)
	if err != nil {
		return sshSystemdSnapshot{}, err
	}
	return sshSystemdSnapshot{summary: summary, units: previous}, nil
}
