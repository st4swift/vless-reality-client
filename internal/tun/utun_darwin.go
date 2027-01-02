//go:build darwin

package tun

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"vless-reality-client/internal/inbound"
	"vless-reality-client/internal/macos"
	"vless-reality-client/internal/router"
)

const (
	sysprotoControl = 2 // SYSPROTO_CONTROL from <sys/kern_control.h>
	utunControlName = "com.apple.net.utun_control"
	utunOptIfname   = 2
	tunLocalIP      = "198.18.0.1"
	tunPeerIP       = "198.18.0.2"
	tunMTU          = 1500
	nicID           = tcpip.NICID(1)
)

type dnsBackup struct {
	Services map[string][]string `json:"services"`
}

type Manager struct {
	mu          sync.Mutex
	active      bool
	ifName      string
	fd          int
	physRoute   macos.DefaultRoute
	serverIPs   []string
	bypassHosts []string
	dnsBackup   string
	fakeDNS     *FakeDNS
	netStack    *stack.Stack
	linkEP      *channel.Endpoint
	cancel      context.CancelFunc
	dialer      inbound.OutboundDialer
	router      *router.Router
	directDNS   string
	stateDir    string
}

func NewManager(stateDir string, r *router.Router, dialer inbound.OutboundDialer, directDNS string) *Manager {
	return &Manager{
		dnsBackup: filepath.Join(stateDir, "macos_dns_backup.json"),
		router:    r,
		dialer:    dialer,
		directDNS: directDNS,
		stateDir:  stateDir,
	}
}

func (m *Manager) Active() (bool, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active, m.ifName
}

func (m *Manager) PhysIfIndex() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.physRoute.IfIndex
}

func (m *Manager) LookupDomain(ip netip.Addr) (string, bool) {
	m.mu.Lock()
	fd := m.fakeDNS
	m.mu.Unlock()
	if fd == nil {
		return "", false
	}
	return fd.LookupDomain(ip)
}

func (m *Manager) Start(parentCtx context.Context, serverIPs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active {
		return nil
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("TUN mode requires root privileges (run with sudo)")
	}

	dr, err := macos.GetDefaultRoute()
	if err != nil {
		return fmt.Errorf("detect default route: %w", err)
	}
	m.physRoute = dr

	fd, ifName, err := openUTUN()
	if err != nil {
		return fmt.Errorf("open utun: %w", err)
	}
	m.fd = fd
	m.ifName = ifName

	directDialer := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: macos.BoundInterfaceControl(dr.IfIndex),
	}
	m.fakeDNS = NewFakeDNS(m.router, m.directDNS, directDialer)

	// Build gVisor user-space TCP/IP stack
	s, ep, err := m.initNetstack(parentCtx)
	if err != nil {
		_ = unix.Close(fd)
		return err
	}
	m.netStack = s
	m.linkEP = ep

	m.serverIPs = append([]string(nil), serverIPs...)

	// Configure utun interface, bypass routes, split default routes, and DNS
	if err := m.configureRoutesAndDNS(m.serverIPs); err != nil {
		s.Close()
		_ = unix.Close(fd)
		return err
	}

	ctx, cancel := context.WithCancel(parentCtx)
	m.cancel = cancel
	m.active = true

	go m.pumpUTUNToStack(ctx, fd, ep)
	go m.pumpStackToUTUN(ctx, fd, ep)
	go m.sleepWakeWatchdog(ctx)

	log.Printf("[tun] started %s (%s/15, phys=%s gw=%s)", ifName, tunLocalIP, dr.Interface, dr.Gateway)
	return nil
}

func (m *Manager) UpdateBypassHosts(serverIPs []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.serverIPs = append(m.serverIPs, serverIPs...)
	if !m.active || m.physRoute.Gateway == "" {
		return
	}
	for _, ip := range serverIPs {
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() {
			_ = exec.Command("route", "-n", "add", "-host", addr.String(), m.physRoute.Gateway).Run()
			m.bypassHosts = append(m.bypassHosts, addr.String())
		}
	}
}

func (m *Manager) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		m.restoreDNS()
		return nil
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.teardownRoutes()
	m.restoreDNS()
	if m.netStack != nil {
		m.netStack.Close()
		m.netStack = nil
	}
	if m.fd > 0 {
		_ = unix.Close(m.fd)
		m.fd = 0
	}
	m.active = false
	log.Printf("[tun] stopped %s and restored routes/DNS", m.ifName)
	return nil
}

func openUTUN() (int, string, error) {
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return -1, "", err
	}
	ctlInfo := &unix.CtlInfo{}
	copy(ctlInfo.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, ctlInfo); err != nil {
		_ = unix.Close(fd)
		return -1, "", err
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: ctlInfo.Id, Unit: 0}); err != nil {
		_ = unix.Close(fd)
		return -1, "", err
	}
	ifName, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		_ = unix.Close(fd)
		return -1, "", err
	}
	ifName = strings.TrimRight(ifName, "\x00")
	return fd, ifName, nil
}

func (m *Manager) configureRoutesAndDNS(serverIPs []string) error {
	if out, err := exec.Command("ifconfig", m.ifName, "inet", tunLocalIP, tunPeerIP, "netmask", "255.254.0.0", "mtu", fmt.Sprint(tunMTU), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ifconfig %s: %w (%s)", m.ifName, err, string(out))
	}

	m.bypassHosts = nil
	if m.physRoute.Gateway != "" {
		// Add an interface-scoped default route on the physical NIC so sockets bound
		// via IP_BOUND_IF (all DIRECT traffic, VPS dials, and direct DNS) bypass utun.
		if m.physRoute.Interface != "" {
			_ = exec.Command("route", "-n", "add", "-ifscope", m.physRoute.Interface, "default", m.physRoute.Gateway).Run()
		}
		for _, ip := range serverIPs {
			if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() {
				_ = exec.Command("route", "-n", "add", "-host", addr.String(), m.physRoute.Gateway).Run()
				m.bypassHosts = append(m.bypassHosts, addr.String())
			}
		}
		if directHost, _, err := net.SplitHostPort(m.directDNS); err == nil {
			if addr, err := netip.ParseAddr(directHost); err == nil && addr.Is4() {
				_ = exec.Command("route", "-n", "add", "-host", addr.String(), m.physRoute.Gateway).Run()
				m.bypassHosts = append(m.bypassHosts, addr.String())
			}
		}
	}

	_ = exec.Command("route", "-n", "delete", "-net", "0.0.0.0/1").Run()
	_ = exec.Command("route", "-n", "delete", "-net", "128.0.0.0/1").Run()
	_ = exec.Command("route", "-n", "add", "-net", "0.0.0.0/1", tunPeerIP).Run()
	_ = exec.Command("route", "-n", "add", "-net", "128.0.0.0/1", tunPeerIP).Run()
	_ = exec.Command("route", "-n", "add", "-net", "198.18.0.0/15", "-interface", m.ifName).Run()

	m.backupAndSetDNS()
	return nil
}

func (m *Manager) teardownRoutes() {
	_ = exec.Command("route", "-n", "delete", "-net", "0.0.0.0/1").Run()
	_ = exec.Command("route", "-n", "delete", "-net", "128.0.0.0/1").Run()
	_ = exec.Command("route", "-n", "delete", "-net", "198.18.0.0/15").Run()
	if m.physRoute.Interface != "" && m.physRoute.Gateway != "" {
		_ = exec.Command("route", "-n", "delete", "-ifscope", m.physRoute.Interface, "default", m.physRoute.Gateway).Run()
	}
	for _, h := range m.bypassHosts {
		_ = exec.Command("route", "-n", "delete", "-host", h).Run()
	}
	m.bypassHosts = nil
}

func (m *Manager) backupAndSetDNS() {
	services, err := macos.ListActiveNetworkServices()
	if err != nil {
		return
	}
	if _, err := os.Stat(m.dnsBackup); os.IsNotExist(err) {
		bk := dnsBackup{Services: make(map[string][]string)}
		for _, svc := range services {
			out, err := exec.Command("networksetup", "-getdnsservers", svc).Output()
			if err != nil {
				continue
			}
			txt := strings.TrimSpace(string(out))
			if strings.Contains(txt, "aren't any DNS Servers") {
				bk.Services[svc] = []string{"empty"}
			} else {
				var list []string
				for _, l := range strings.Split(txt, "\n") {
					l = strings.TrimSpace(l)
					if l != "" {
						list = append(list, l)
					}
				}
				bk.Services[svc] = list
			}
		}
		if data, err := json.MarshalIndent(bk, "", "  "); err == nil {
			_ = os.WriteFile(m.dnsBackup, data, 0600)
		}
	}
	// Use tunPeerIP (198.18.0.2) as the system DNS server so macOS routes DNS packets
	// into utun instead of delivering them to local loopback (lo0).
	for _, svc := range services {
		_ = exec.Command("networksetup", "-setdnsservers", svc, tunPeerIP).Run()
	}
	flushDNSCache()
}

func (m *Manager) restoreDNS() {
	data, err := os.ReadFile(m.dnsBackup)
	if err != nil {
		return
	}
	var bk dnsBackup
	if err := json.Unmarshal(data, &bk); err == nil {
		for svc, servers := range bk.Services {
			if len(servers) == 0 || servers[0] == "empty" {
				_ = exec.Command("networksetup", "-setdnsservers", svc, "empty").Run()
			} else {
				args := append([]string{"-setdnsservers", svc}, servers...)
				_ = exec.Command("networksetup", args...).Run()
			}
		}
	}
	_ = os.Remove(m.dnsBackup)
	flushDNSCache()
}

func flushDNSCache() {
	_ = exec.Command("dscacheutil", "-flushcache").Run()
	_ = exec.Command("killall", "-HUP", "mDNSResponder").Run()
}

func (m *Manager) initNetstack(ctx context.Context) (*stack.Stack, *channel.Endpoint, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})

	// Tune gVisor TCP for high-BDP 4K streaming (YouTube/Netflix/Apple TV) & large GitHub transfers
	sackEnabled := tcpip.TCPSACKEnabled(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sackEnabled)
	modRecv := tcpip.TCPModerateReceiveBufferOption(true)
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRecv)
	cc := tcpip.CongestionControlOption("cubic")
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &cc)
	recvBuf := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 512 * 1024, Max: 4 * 1024 * 1024}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &recvBuf)
	sendBuf := tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 512 * 1024, Max: 4 * 1024 * 1024}
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &sendBuf)

	ep := channel.New(2048, tunMTU, "")
	if err := s.CreateNIC(nicID, ep); err != nil {
		return nil, nil, fmt.Errorf("gvisor CreateNIC: %v", err)
	}
	_ = s.SetPromiscuousMode(nicID, true)
	_ = s.SetSpoofing(nicID, true)
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nicID}})

	// TCP forwarder with 1 MiB initial receive window
	tcpFwd := tcp.NewForwarder(s, 1<<20, 2048, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		var wq waiter.Queue
		tep, err := r.CreateEndpoint(&wq)
		if err != nil {
			r.Complete(true)
			return
		}
		r.Complete(false)
		tep.SocketOptions().SetKeepAlive(true)
		clientConn := gonet.NewTCPConn(&wq, tep)

		go func() {
			defer clientConn.Close()
			dstIP := id.Local.Addr()
			dstPort := id.Local.Port()
			host := dstIP.String()
			if dom, ok := m.fakeDNS.LookupDomain(dstIP); ok {
				host = dom
			}
			remote, derr := m.dialer.DialTCP(ctx, host, dstPort)
			if derr != nil {
				return
			}
			defer remote.Close()
			inbound.RelayBiDirectional(clientConn, clientConn, remote)
		}()
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)

	// UDP forwarder (intercepts DNS port 53 -> FakeDNS, drops QUIC/UDP 443 on PROXY so apps fall back to TCP Vision, forwards other UDP)
	udpFwd := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		dstIP := id.Local.Addr()
		dstPort := id.Local.Port()

		// Reject QUIC (UDP 443) for proxied destinations so Chrome/Gemini/Safari immediately
		// fall back to HTTP/2 over TCP (VLESS + REALITY + Vision).
		if dstPort == 443 {
			host := dstIP.String()
			if dom, ok := m.fakeDNS.LookupDomain(dstIP); ok {
				host = dom
			}
			if m.router.Match(host) != router.ActionDirect {
				return false
			}
		}

		var wq waiter.Queue
		uep, err := r.CreateEndpoint(&wq)
		if err != nil {
			return false
		}
		uConn := gonet.NewUDPConn(&wq, uep)

		go func() {
			defer uConn.Close()
			if dstPort == 53 {
				buf := make([]byte, 4096)
				for {
					_ = uConn.SetReadDeadline(time.Now().Add(5 * time.Second))
					n, err := uConn.Read(buf)
					if err != nil || n == 0 {
						return
					}
					if resp := m.fakeDNS.HandleDNSQuery(ctx, buf[:n]); len(resp) > 0 {
						_, _ = uConn.Write(resp)
					}
				}
			}

			host := dstIP.String()
			if dom, ok := m.fakeDNS.LookupDomain(dstIP); ok {
				host = dom
			}
			remote, derr := m.dialer.DialUDP(ctx, host, dstPort)
			if derr != nil {
				return
			}
			defer remote.Close()

			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				buf := make([]byte, 65535)
				for {
					_ = uConn.SetReadDeadline(time.Now().Add(45 * time.Second))
					n, err := uConn.Read(buf)
					if err != nil {
						return
					}
					if err := remote.WritePacket(buf[:n]); err != nil {
						return
					}
				}
			}()
			go func() {
				defer wg.Done()
				buf := make([]byte, 65535)
				for {
					_ = remote.SetDeadline(time.Now().Add(45 * time.Second))
					n, err := remote.ReadPacket(buf)
					if err != nil {
						return
					}
					if _, err := uConn.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			wg.Wait()
		}()
		return true
	})
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udpFwd.HandlePacket)

	return s, ep, nil
}

func (m *Manager) pumpUTUNToStack(ctx context.Context, fd int, ep *channel.Endpoint) {
	raw := make([]byte, 4+tunMTU+64)
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		n, err := unix.Read(fd, raw)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if n <= 4 {
			continue
		}
		// macOS utun prepends 4-byte address family (AF_INET == 2 in network byte order)
		af := binary.BigEndian.Uint32(raw[:4])
		if af != unix.AF_INET {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
			Payload: buffer.MakeWithData(raw[4:n]),
		})
		ep.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
}

func (m *Manager) pumpStackToUTUN(ctx context.Context, fd int, ep *channel.Endpoint) {
	out := make([]byte, 4+tunMTU+256)
	out[0], out[1], out[2], out[3] = 0, 0, 0, unix.AF_INET
	for {
		pkt := ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		view := pkt.ToView()
		data := view.AsSlice()
		need := 4 + len(data)
		if need > len(out) {
			out = make([]byte, need)
			out[0], out[1], out[2], out[3] = 0, 0, 0, unix.AF_INET
		}
		copy(out[4:need], data)
		_, _ = unix.Write(fd, out[:need])
		view.Release()
		pkt.DecRef()
	}
}

// sleepWakeWatchdog detects macOS sleep/wake (using wall clock, since monotonic clock
// pauses during macOS sleep) and also periodically checks for Wi-Fi reconnect / DHCP
// route drift, automatically re-detecting the physical interface and repairing TUN routes & DNS.
func (m *Manager) sleepWakeWatchdog(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	lastWall := time.Now().Round(0)
	tickCount := 0

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			nowWall := now.Round(0)
			wallDelta := nowWall.Sub(lastWall)
			lastWall = nowWall
			tickCount++

			if wallDelta > 15*time.Second {
				log.Printf("[tun] detected macOS sleep/wake (%v), waiting for Wi-Fi and repairing TUN...", wallDelta.Round(time.Second))
				select {
				case <-ctx.Done():
					return
				case <-time.After(2 * time.Second):
				}
				m.repairNetwork(ctx, "sleep/wake")

				// Second verification pass after 5s in case configd/DHCP finishes late after wake
				select {
				case <-ctx.Done():
					return
				case <-time.After(5 * time.Second):
				}
				if !m.isNetworkHealthy() {
					m.repairNetwork(ctx, "post-wake-verify")
				}
				lastWall = time.Now().Round(0)
				continue
			}

			// Every 15s, verify TUN routes, -ifscope default route, and physical gateway
			if tickCount%3 == 0 && !m.isNetworkHealthy() {
				m.repairNetwork(ctx, "route-drift")
				lastWall = time.Now().Round(0)
			}
		}
	}
}

func (m *Manager) isNetworkHealthy() bool {
	m.mu.Lock()
	active := m.active
	ifName := m.ifName
	phys := m.physRoute
	m.mu.Unlock()
	if !active {
		return true
	}

	// 1. Verify current physical default route still matches cached interface & gateway
	cur, err := macos.GetDefaultRoute()
	if err != nil || strings.HasPrefix(cur.Interface, "utun") {
		return false
	}
	if cur.Interface != phys.Interface || cur.Gateway != phys.Gateway || cur.IfIndex != phys.IfIndex {
		return false
	}

	// 2. Verify TUN split route (0/1) still directs public traffic into utun
	out, err := exec.Command("route", "-n", "get", "1.1.1.1").Output()
	if err != nil || !strings.Contains(string(out), "interface: "+ifName) {
		return false
	}

	// 3. Verify physical NIC -ifscope default route still exists for DIRECT / IP_BOUND_IF traffic
	if phys.Interface != "" && phys.Gateway != "" {
		ifOut, err := exec.Command("route", "-n", "get", "-ifscope", phys.Interface, "default").Output()
		if err != nil || !strings.Contains(string(ifOut), "gateway: "+phys.Gateway) {
			return false
		}
	}
	return true
}

func (m *Manager) repairNetwork(ctx context.Context, reason string) {
	dr, ok := waitForPhysicalDefaultRoute(ctx, 20*time.Second)
	if !ok {
		log.Printf("[tun] repair (%s): physical default route not ready yet", reason)
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.active {
		return
	}

	// Clean up stale -ifscope / host bypass routes if physical NIC or gateway changed
	if m.physRoute.Interface != dr.Interface || m.physRoute.Gateway != dr.Gateway {
		if m.physRoute.Interface != "" && m.physRoute.Gateway != "" {
			_ = exec.Command("route", "-n", "delete", "-ifscope", m.physRoute.Interface, "default", m.physRoute.Gateway).Run()
		}
		for _, h := range m.bypassHosts {
			_ = exec.Command("route", "-n", "delete", "-host", h).Run()
		}
		m.physRoute = dr
		if m.fakeDNS != nil {
			m.fakeDNS.SetDirectDialer(&net.Dialer{
				Timeout: 5 * time.Second,
				Control: macos.BoundInterfaceControl(dr.IfIndex),
			})
		}
	} else if m.physRoute.IfIndex != dr.IfIndex {
		m.physRoute = dr
		if m.fakeDNS != nil {
			m.fakeDNS.SetDirectDialer(&net.Dialer{
				Timeout: 5 * time.Second,
				Control: macos.BoundInterfaceControl(dr.IfIndex),
			})
		}
	}

	if err := m.configureRoutesAndDNS(m.serverIPs); err != nil {
		log.Printf("[tun] repair (%s) failed: %v", reason, err)
		return
	}
	log.Printf("[tun] repaired TUN network state (reason=%s, phys=%s gw=%s)", reason, dr.Interface, dr.Gateway)
}

func waitForPhysicalDefaultRoute(ctx context.Context, maxWait time.Duration) (macos.DefaultRoute, bool) {
	deadline := time.Now().Add(maxWait)
	for {
		if dr, err := macos.GetDefaultRoute(); err == nil && dr.Interface != "" && dr.Gateway != "" && !strings.HasPrefix(dr.Interface, "utun") {
			return dr, true
		}
		if time.Now().After(deadline) {
			return macos.DefaultRoute{}, false
		}
		select {
		case <-ctx.Done():
			return macos.DefaultRoute{}, false
		case <-time.After(1 * time.Second):
		}
	}
}

var _ = io.EOF
