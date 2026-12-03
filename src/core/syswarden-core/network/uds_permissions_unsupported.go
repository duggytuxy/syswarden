//go:build !linux

package network

import (
	"fmt"
	"net"
)

func listenUDSProducer(string, func(*net.UnixConn, string) (udsProducerIdentity, error)) (*net.UnixConn, udsProducerIdentity, func() error, error) {
	return nil, udsProducerIdentity{}, nil, fmt.Errorf("authenticated UDS producers require Linux kernel credentials")
}

func configureUDSProducerAccess(*net.UnixConn, string) (udsProducerIdentity, error) {
	return udsProducerIdentity{}, fmt.Errorf("authenticated UDS producers require Linux kernel credentials")
}

func newUDSCredentialsBuffer() []byte { return nil }

func authorizedUDSCredentials([]byte, int, []uint32) bool { return false }
