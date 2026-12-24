package firewall

import (
	"errors"
	"strconv"
	"strings"

	"syswarden-cli/config"
)

// Discovery produces unscoped accepts. Never copy a declared port into that
// list, even if a matching listener happens to be present during a reload.
func discoverHostPorts(c *config.Config, ssh, ha string, discover func() ([]string, []string)) ([]string, []string, error) {
	switch c.FirewallPolicyMode {
	case "", "host":
		tcp, udp := discover()
		return tcp, udp, nil
	case "lists":
		return nil, nil, nil
	case config.DeclaredPolicyMode:
		return nil, nil, validateDeclaredPorts(c, ssh, ha)
	default:
		return nil, nil, errors.New("unknown firewall policy mode")
	}
}

func validateDeclaredPorts(c *config.Config, ssh, ha string) error {
	if err := config.ValidateOperatorPolicy(c.OperatorPolicy); err != nil {
		return err
	}
	if err := config.ValidateDeclaredPolicy(c.FirewallPolicyMode, c.OperatorPolicy); err != nil {
		return err
	}
	reserved := map[string]bool{"62026": true, "62027": true}
	reserved[ssh], reserved[ha] = true, true
	if c.LANMode && c.HoneyPorts != "" {
		ports, err := canonicalHoneyPorts(c.HoneyPorts)
		if err != nil {
			return err
		}
		for _, port := range strings.Split(ports, ", ") {
			reserved[port] = true
		}
	}
	for _, rule := range c.OperatorPolicy.Rules {
		if rule.Protocol == config.OperatorPolicyProtocolTCP && reserved[strconv.Itoa(int(rule.DestinationPort))] {
			return errors.New("declared TCP rule conflicts with a reserved service or honeyport")
		}
	}
	return nil
}
