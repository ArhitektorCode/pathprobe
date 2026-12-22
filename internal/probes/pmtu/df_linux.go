//go:build linux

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
			// Prefer IPV6_PMTUDISC_PROBE so kernel PMTU cache does not mask true path MTU.
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE)
			if sockErr != nil {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
			}
			return
		}
		sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE)
		if sockErr != nil {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

func isOSMsgTooLong(err error) bool {
	return errors.Is(err, unix.EMSGSIZE)
}
