//go:build !darwin

package tun

import (
	"context"
	"fmt"
	"net/netip"

	"vless-reality-client/internal/inbound"
	"vless-reality-client/internal/router"
)

type Manager struct{}

func NewManager(_ string, _ *router.Router, _ inbound.OutboundDialer, _ string) *Manager {
	return &Manager{}
}

func (m *Manager) Active() (bool, string)               { return false, "" }
func (m *Manager) PhysIfIndex() int                     { return 0 }
func (m *Manager) LookupDomain(netip.Addr) (string, bool) { return "", false }
func (m *Manager) UpdateBypassHosts([]string)           {}
func (m *Manager) Stop() error                          { return nil }
func (m *Manager) Start(_ context.Context, _ []string) error {
	return fmt.Errorf("TUN mode is only supported on macOS (darwin)")
}
