//go:build darwin

package pmtu

import (
	"errors"
	"net"

	"golang.org/x/sys/unix"
)

func setDontFragment(conn *net.UDPConn, isIPv6 bool) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		if isIPv6 {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_DONTFRAG, 1)
			return
		}
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_DONTFRAG, 1)
	})
	if err != nil {
		return err
	}
	return sockErr
}

func isOSMsgTooLong(err error) bool {
	return errors.Is(err, unix.EMSGSIZE)
}
