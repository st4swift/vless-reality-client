//go:build darwin

package macos

import (
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	ipBoundIF   = 25  // IP_BOUND_IF on Darwin
	ipv6BoundIF = 125 // IPV6_BOUND_IF on Darwin
)

type DefaultRoute struct {
	Interface string
	Gateway   string
	IfIndex   int
}

// GetDefaultRoute returns macOS's primary physical interface and default IPv4 gateway.
func GetDefaultRoute() (DefaultRoute, error) {
	out, err := exec.Command("route", "-n", "get", "default").Output()
	if err != nil {
		return DefaultRoute{}, fmt.Errorf("route get default: %w", err)
	}
	var dr DefaultRoute
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "gateway:") {
			dr.Gateway = strings.TrimSpace(strings.TrimPrefix(line, "gateway:"))
		} else if strings.HasPrefix(line, "interface:") {
			dr.Interface = strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
		}
	}
	if dr.Interface == "" {
		return DefaultRoute{}, fmt.Errorf("no default interface found")
	}
	iface, err := net.InterfaceByName(dr.Interface)
	if err != nil {
		return dr, err
	}
	dr.IfIndex = iface.Index
	return dr, nil
}

// BoundInterfaceControl returns a net.Dialer.Control function that binds outbound sockets
// directly to the physical interface index (IP_BOUND_IF / IPV6_BOUND_IF) to prevent TUN loops.
func BoundInterfaceControl(ifIndex int) func(network, address string, c syscall.RawConn) error {
	if ifIndex <= 0 {
		return nil
	}
	return func(network, _ string, c syscall.RawConn) error {
		var sockErr error
		err := c.Control(func(fd uintptr) {
			if strings.HasSuffix(network, "6") {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, ipv6BoundIF, ifIndex)
			} else {
				sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, ipBoundIF, ifIndex)
			}
		})
		if err != nil {
			return err
		}
		return sockErr
	}
}
