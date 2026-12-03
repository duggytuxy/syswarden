package config

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type releaseTrustRootSet struct {
	Schema string             `json:"schema"`
	Keys   []releaseTrustRoot `json:"keys"`
}

type releaseTrustRoot struct {
	ID        string `json:"id"`
	PublicKey string `json:"public_key"`
}

// DecodeReleaseTrustRoots reads the immutable trust inventory compiled into
// each native reader. Public key IDs and their encoding must be canonical.
func DecodeReleaseTrustRoots(data []byte) (map[string]ed25519.PublicKey, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var roots releaseTrustRootSet
	if err := decoder.Decode(&roots); err != nil {
		return nil, fmt.Errorf("decode embedded release trust roots: %w", err)
	}

	canonical, err := json.Marshal(&roots)
	if err != nil {
		return nil, fmt.Errorf("encode embedded release trust roots: %w", err)
	}
	canonical = append(canonical, '\n')
	if !bytes.Equal(canonical, data) {
		return nil, errors.New("embedded release trust roots are not canonical JSON")
	}
	if roots.Schema != "syswarden-release-trust-roots/v1" {
		return nil, fmt.Errorf("unsupported embedded release trust-root schema %q", roots.Schema)
	}
	keys := make(map[string]ed25519.PublicKey, len(roots.Keys))
	previousID := ""
	for _, root := range roots.Keys {
		if !validNativeReleaseKeyID(root.ID) {
			return nil, fmt.Errorf("embedded release key ID %q is invalid", root.ID)
		}
		if previousID != "" && root.ID <= previousID {
			return nil, errors.New("embedded release keys must have unique, sorted IDs")
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(root.PublicKey)
		if err != nil {
			return nil, fmt.Errorf("decode embedded release key %q: %w", root.ID, err)
		}
		if len(decoded) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("embedded release key %q has length %d, want %d", root.ID, len(decoded), ed25519.PublicKeySize)
		}
		if base64.StdEncoding.EncodeToString(decoded) != root.PublicKey {
			return nil, fmt.Errorf("embedded release key %q is not canonical base64", root.ID)
		}
		keys[root.ID] = ed25519.PublicKey(bytes.Clone(decoded))
		previousID = root.ID
	}
	return keys, nil
}

func validNativeReleaseKeyID(value string) bool {
	if value == "" || len(value) > 64 || value[0] == '.' {
		return false
	}
	for _, character := range value {
		if (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') || strings.ContainsRune("._-", character) {
			continue
		}
		return false
	}
	return true
}

func parseCanonicalSignature(data []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > 256 || data[len(data)-1] != '\n' {
		return nil, errors.New("manifest signature asset is not canonical base64")
	}
	encoded := string(data[:len(data)-1])
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode manifest signature: %w", err)
	}
	if len(decoded) != ed25519.SignatureSize {
		return nil, fmt.Errorf("manifest signature length is %d, want %d", len(decoded), ed25519.SignatureSize)
	}
	if base64.StdEncoding.EncodeToString(decoded)+"\n" != string(data) {
		return nil, errors.New("manifest signature asset is not canonical base64")
	}
	return decoded, nil
}

// VerifyNativeReleaseSignature authenticates the exact manifest wire bytes.
func VerifyNativeReleaseSignature(manifest, detached []byte, key ed25519.PublicKey) error {
	if len(key) != ed25519.PublicKeySize {
		return errors.New("manifest release key is invalid")
	}
	sig, err := parseCanonicalSignature(detached)
	if err != nil {
		return err
	}
	if !ed25519.Verify(key, manifest, sig) {
		return errors.New("Ed25519 manifest signature is invalid")
	}
	return nil
}
