//go:build !darwin

package macos

import "syscall"

type DefaultRoute struct {
	Interface string
	Gateway   string
	IfIndex   int
}

func GetDefaultRoute() (DefaultRoute, error) {
	return DefaultRoute{}, nil
}

func BoundInterfaceControl(_ int) func(network, address string, c syscall.RawConn) error {
	return nil
}
