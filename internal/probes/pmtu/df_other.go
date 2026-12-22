//go:build !linux && !windows && !darwin

package pmtu

import (
	"errors"
	"net"
	"syscall"
)

var errDFUnsupported = errors.New("Don't Fragment socket option is not implemented on this OS")

func setDontFragment(_ *net.UDPConn, _ bool) error {
	return errDFUnsupported
}

func isOSMsgTooLong(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}
