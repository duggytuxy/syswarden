//go:build linux

package sshpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
)

// GetConnectionCredentials returns PID and UID in one broker response. Both
// must be present with their exact types; optional metadata never supplies
// authority. In particular, an embedded ProcessFD description is not a pidfd.
func verifySSHManagerCredentials(wire []byte) error {
	data, err := decodeSSHBusValue(wire, "a{sv}")
	if err != nil {
		return err
	}
	var rows []json.RawMessage
	if json.Unmarshal(data, &rows) != nil || len(rows) != 1 {
		return ErrInventoryUnsafe
	}
	decoder := json.NewDecoder(bytes.NewReader(rows[0]))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return ErrInventoryUnsafe
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] || len(seen) >= 5 {
			return ErrInventoryUnsafe
		}
		seen[key] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return ErrInventoryUnsafe
		}
		signature := ""
		switch key {
		case "ProcessID", "UnixUserID":
			signature = "u"
		case "ProcessFD":
			signature = "h"
		case "UnixGroupIDs":
			signature = "au"
		case "LinuxSecurityLabel":
			signature = "ay"
		default:
			return ErrInventoryUnsafe
		}
		body, err := decodeSSHBusValue(value, signature)
		if err != nil || bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
			return errors.Join(ErrInventoryUnsafe, err)
		}
		switch key {
		case "ProcessID", "UnixUserID":
			var actual uint32
			if json.Unmarshal(body, &actual) != nil || (key == "ProcessID" && actual != 1) || (key == "UnixUserID" && actual != 0) {
				return ErrInventoryUnsafe
			}
		case "UnixGroupIDs":
			var groups []uint32
			if len(body) == 0 || body[0] != '[' || json.Unmarshal(body, &groups) != nil || groups == nil || len(groups) > 256 {
				return ErrInventoryUnsafe
			}
		case "LinuxSecurityLabel":
			var label []uint8
			if len(body) == 0 || body[0] != '[' || json.Unmarshal(body, &label) != nil || label == nil || len(label) > 4096 {
				return ErrInventoryUnsafe
			}
		}
	}
	if token, err = decoder.Token(); err != nil || token != json.Delim('}') || !seen["ProcessID"] || !seen["UnixUserID"] {
		return ErrInventoryUnsafe
	}
	if _, err = decoder.Token(); err != io.EOF {
		return ErrInventoryUnsafe
	}
	return nil
}

func querySSHStartupWithCredentials(ctx context.Context, unit string, execute sshStartupQuery) ([]byte, error) {
	if ctx == nil || execute == nil || !validSSHStartupQuery(unit) {
		return nil, ErrInventoryUnsafe
	}
	identity := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		wire, err := execute(ctx, "manager-credentials")
		if err != nil {
			return err
		}
		return errors.Join(verifySSHManagerCredentials(wire), ctx.Err())
	}
	if err := identity(); err != nil {
		return nil, err
	}
	wire, err := execute(ctx, unit)
	if err = errors.Join(err, identity(), ctx.Err()); err != nil {
		return nil, err
	}
	return wire, nil
}
