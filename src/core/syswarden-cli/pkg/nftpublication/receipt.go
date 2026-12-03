// Package nftpublication decodes the firewall writer's private publication receipt.
// A source digest binds the exact persistent bytes. Removing policy also requires
// independent ownership and preservation checks in the firewall package.
package nftpublication

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

const (
	ReceiptName               = ".firewall-policy-ownership-v1.json"
	PolicyPath                = "/etc/syswarden/syswarden.nft"
	Schema                    = "syswarden-generated-policy-v1"
	MaximumReceiptBytes       = 128 << 10
	MaximumSourceBytes        = 48 << 20
	MaximumOperatorBytes      = 64 << 10
	IPv6ControlPlaneVersion   = "ipv6-host-v1"
	ListPolicyVersion         = "list-filter-v1"
	StrictAllowForwardVersion = "protected-ingress-v1"
)

var transactionID = regexp.MustCompile(`^[0-9a-f]{16}$`)
var interfaceName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)

func ValidTransactionID(value string) bool { return transactionID.MatchString(value) }
func ValidInterfaceName(value string) bool { return interfaceName.MatchString(value) }

type InetInputs struct {
	Geo, ASN, Strict, WireGuard, Honey bool
	SSHPort, WireGuardSubnet           string
	TCPPorts, UDPPorts, HoneyPorts     []string
	LAN4, LAN6                         []string
}

type BaseInputs struct {
	Inet         InetInputs
	Interfaces   []string
	ARP          bool
	ARPAddresses []string
}

type Generation struct {
	PolicyMode         string     `json:"policy_mode,omitempty"`
	Base               BaseInputs `json:"base"`
	OperatorChain      string     `json:"operator_chain"`
	IPv6ControlPlane   string     `json:"ipv6_control_plane,omitempty"`
	ForwardStrictAllow string     `json:"forward_strict_allow,omitempty"`
}

type Receipt struct {
	Schema       string     `json:"schema"`
	Transaction  string     `json:"transaction_id"`
	SourceSHA256 string     `json:"source_sha256"`
	Generation   Generation `json:"generation"`
}

func Decode(content []byte) (Receipt, error) {
	var record Receipt
	if len(content) == 0 || len(content) > MaximumReceiptBytes || json.Unmarshal(content, &record) != nil {
		return record, fmt.Errorf("generated policy ownership is not a bounded record")
	}
	canonical, err := json.Marshal(record)
	if err != nil || !bytes.Equal(append(canonical, '\n'), content) || record.Schema != Schema ||
		!ValidTransactionID(record.Transaction) || ValidateDigest(record.SourceSHA256) != nil ||
		len(record.Generation.OperatorChain) == 0 || len(record.Generation.OperatorChain) > MaximumOperatorBytes ||
		record.Generation.IPv6ControlPlane != "" && record.Generation.IPv6ControlPlane != IPv6ControlPlaneVersion {
		return record, fmt.Errorf("generated policy ownership has noncanonical or inconsistent fields")
	}
	if err := ValidateListPolicy(record.Generation.PolicyMode, record.Generation.Base); err != nil {
		return record, err
	}
	if err := ValidateStrictForward(record.Generation.ForwardStrictAllow, record.Generation.Base); err != nil {
		return record, err
	}
	return record, nil
}

func ValidateListPolicy(mode string, base BaseInputs) error {
	if mode == "" {
		return nil
	}
	if mode != ListPolicyVersion || base.ARP || base.Inet.Geo || base.Inet.ASN || base.Inet.Strict || base.Inet.WireGuard || base.Inet.Honey {
		return fmt.Errorf("invalid list-only firewall generation")
	}
	return nil
}

func ValidateStrictForward(version string, base BaseInputs) error {
	if version == "" {
		return nil
	}
	if version != StrictAllowForwardVersion || !base.Inet.Strict || len(base.Interfaces) == 0 || len(base.Interfaces) > 32 {
		return fmt.Errorf("unsupported strict allow forward generation or missing protected scope")
	}
	seen := make(map[string]bool)
	for _, name := range base.Interfaces {
		if !ValidInterfaceName(name) || seen[name] {
			return fmt.Errorf("strict allow forward scope has a noncanonical or duplicate interface")
		}
		seen[name] = true
	}
	return nil
}

func ValidateDigest(value string) error {
	if len(value) != sha256.Size*2 || value != strings.ToLower(value) {
		return fmt.Errorf("invalid lowercase SHA-256 digest")
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != sha256.Size {
		return fmt.Errorf("invalid SHA-256 digest")
	}
	return nil
}

// Prepare binds the exact source and writer inputs before the firewall transaction.
func Prepare(source []byte, generation *Generation, transaction string) ([]byte, error) {
	if generation == nil {
		return nil, nil
	}
	if len(source) == 0 || len(source) > MaximumSourceBytes || !ValidTransactionID(transaction) {
		return nil, fmt.Errorf("generated policy ownership lacks bounded transaction input")
	}
	baseEnd := bytes.Index(source, []byte("add element "))
	if baseEnd < 0 {
		baseEnd = len(source)
	}
	// The operator chain remains explicitly separate from product ownership.
	// Capture every writer input without imposing retirement profile limits on
	// normal policy application. Retirement separately checks the full model.
	base := source[:baseEnd]
	if generation.OperatorChain == "" || bytes.Count(base, []byte(generation.OperatorChain)) != 1 {
		return nil, fmt.Errorf("generated policy ownership does not match its operator chain")
	}
	sum := sha256.Sum256(source)
	record := Receipt{Schema: Schema, Transaction: transaction, SourceSHA256: hex.EncodeToString(sum[:]), Generation: *generation}
	content, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	content = append(content, '\n')
	if _, err := Decode(content); err != nil {
		return nil, err
	}
	return content, nil
}
