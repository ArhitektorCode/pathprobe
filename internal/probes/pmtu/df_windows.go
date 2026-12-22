//go:build windows

package pmtu

import (
	"errors"
	"net"

	"golang.org/x/sys/windows"
)

// WinSock2 IP_DONTFRAGMENT / IPV6_DONTFRAG option numbers (ws2ipdef.h).
const (
	winIPDontFragment = 14
	winIPv6DontFrag   = 14
	winPMTUDiscDo     = 1
)

func setDontFragment(conn *net.UDPConn, isIPv6 bool) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	err = raw.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if isIPv6 {
			sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, winIPv6DontFrag, 1)
			if sockErr != nil {
				sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_MTU_DISCOVER, winPMTUDiscDo)
			}
			return
		}
		sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IP, winIPDontFragment, 1)
		if sockErr != nil {
			sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_MTU_DISCOVER, winPMTUDiscDo)
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}

func isOSMsgTooLong(err error) bool {
	return errors.Is(err, windows.WSAEMSGSIZE)
}
