package daemon

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"vless-reality-client/internal/config"
	"vless-reality-client/internal/inbound"
	"vless-reality-client/internal/macos"
	"vless-reality-client/internal/protocol"
	"vless-reality-client/internal/router"
	"vless-reality-client/internal/tun"
)

type Status struct {
	PID           int    `json:"pid"`
	ActiveNodeIdx int    `json:"active_node_idx"`
	ActiveNode    string `json:"active_node"`
	ActiveServer  string `json:"active_server"`
	Mode          string `json:"mode"`
	MixedPort     int    `json:"mixed_port"`
	SocksPort     int    `json:"socks_port"`
	SysProxy      string `json:"sys_proxy"`
	TUNActive     bool   `json:"tun_active"`
	TUNInterface  string `json:"tun_interface"`
	ActiveConns   int64  `json:"active_conns"`
	TotalConns    int64  `json:"total_conns"`
}

type Daemon struct {
	cfg      *config.Config
	stateDir string
	verbose  bool

	mu          sync.RWMutex
	nodes       []config.ParsedNode
	activeIdx   int
	sysProxySt  string // "off", "on", "pac"
	listeners   []net.Listener

	router    *router.Router
	sysProxy  *macos.SysProxyManager
	tunMgr    *tun.Manager
	ctrlSrv   *ControlServer

	activeConns atomic.Int64
	totalConns  atomic.Int64
	cancel      context.CancelFunc
}

func New(cfg *config.Config, stateDir string, verbose bool) (*Daemon, error) {
	nodes, err := cfg.AllNodes()
	if err != nil {
		return nil, err
	}
	mode, ok := router.ParseMode(cfg.Mode)
	if !ok {
		mode = router.ModeRule
	}

	d := &Daemon{
		cfg:        cfg,
		stateDir:   stateDir,
		verbose:    verbose,
		nodes:      nodes,
		activeIdx:  0,
		sysProxySt: "off",
		router:     router.New(mode, cfg.Rules),
		sysProxy:   macos.NewSysProxyManager(stateDir),
	}
	d.tunMgr = tun.NewManager(stateDir, d.router, d, cfg.DNSDirect)
	return d, nil
}

func (d *Daemon) Run(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	d.cancel = cancel
	defer d.Shutdown()

	if err := os.MkdirAll(d.stateDir, 0755); err != nil {
		return fmt.Errorf("create state dir: %w", err)
	}

	// Start local inbound listeners (IPv4 + optional IPv6)
	if err := d.startListeners(ctx); err != nil {
		return err
	}

	// Enable macOS system proxy if requested
	if d.cfg.PAC {
		if err := d.SetSystemProxy("pac"); err != nil {
			log.Printf("[sysproxy] enable PAC failed: %v", err)
		}
	} else if d.cfg.SystemProxy {
		if err := d.SetSystemProxy("on"); err != nil {
			log.Printf("[sysproxy] enable failed: %v", err)
		}
	}

	// Enable macOS TUN if requested
	if d.cfg.TUN {
		if err := d.SetTUN(ctx, true); err != nil {
			return fmt.Errorf("enable TUN: %w", err)
		}
	}

	// Start control socket after listeners, system proxy, and TUN are ready
	ctrlSrv, err := StartControlServer(d.stateDir, d)
	if err != nil {
		return fmt.Errorf("start control socket: %w", err)
	}
	d.ctrlSrv = ctrlSrv

	active := d.ActiveNode()
	log.Printf("[vless-mac] running (pid=%d, node=%s [%s], mode=%s, mixed=:%d, socks=:%d)",
		os.Getpid(), active.Raw.Name, active.Addr(), d.router.Mode(), d.cfg.MixedPort, d.cfg.SocksPort)

	<-ctx.Done()
	return nil
}

func (d *Daemon) Shutdown() {
	d.mu.Lock()
	lns := d.listeners
	d.listeners = nil
	d.mu.Unlock()

	for _, ln := range lns {
		_ = ln.Close()
	}
	if d.tunMgr != nil {
		_ = d.tunMgr.Stop()
	}
	if d.sysProxySt != "off" {
		_ = d.sysProxy.Restore()
		d.sysProxySt = "off"
	}
	if d.ctrlSrv != nil {
		d.ctrlSrv.Close()
		d.ctrlSrv = nil
	}
}

func (d *Daemon) RequestStop() {
	if d.cancel != nil {
		d.cancel()
	}
}

func (d *Daemon) startListeners(ctx context.Context) error {
	bindIPs := []string{d.cfg.LocalAddress}
	if d.cfg.AllowLAN {
		bindIPs = []string{"0.0.0.0"}
		if d.cfg.EnableIPv6Inbound {
			bindIPs = append(bindIPs, "::")
		}
	} else if d.cfg.EnableIPv6Inbound && d.cfg.LocalAddress == "127.0.0.1" {
		bindIPs = append(bindIPs, "::1")
	}

	listenPort := func(port int, isMixed bool) error {
		if port <= 0 {
			return nil
		}
		for _, ip := range bindIPs {
			addr := net.JoinHostPort(ip, strconv.Itoa(port))
			ln, err := net.Listen("tcp", addr)
			if err != nil {
				if ip == "::1" || ip == "::" {
					log.Printf("[inbound] ipv6 listen %s skipped: %v", addr, err)
					continue
				}
				return fmt.Errorf("listen %s: %w", addr, err)
			}
			d.mu.Lock()
			d.listeners = append(d.listeners, ln)
			d.mu.Unlock()

			go func(l net.Listener, mixed bool) {
				for {
					conn, err := l.Accept()
					if err != nil {
						return
					}
					if tc, ok := conn.(*net.TCPConn); ok {
						_ = tc.SetNoDelay(true)
					}
					go func(c net.Conn) {
						d.activeConns.Add(1)
						d.totalConns.Add(1)
						defer d.activeConns.Add(-1)
						if mixed {
							inbound.ServeMixed(ctx, c, d)
						} else {
							inbound.ServeSOCKS5(ctx, c, bufio.NewReaderSize(c, 16*1024), d)
						}
					}(conn)
				}
			}(ln, isMixed)
		}
		return nil
	}

	if err := listenPort(d.cfg.MixedPort, true); err != nil {
		return err
	}
	if err := listenPort(d.cfg.SocksPort, false); err != nil {
		return err
	}
	return nil
}

func (d *Daemon) ActiveNode() config.ParsedNode {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.nodes[d.activeIdx]
}

func (d *Daemon) Nodes() ([]config.ParsedNode, int) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	cp := make([]config.ParsedNode, len(d.nodes))
	copy(cp, d.nodes)
	return cp, d.activeIdx
}

func (d *Daemon) SelectNode(selector string) (config.ParsedNode, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if idx, err := strconv.Atoi(selector); err == nil {
		if idx < 0 || idx >= len(d.nodes) {
			return config.ParsedNode{}, fmt.Errorf("node index %d out of range [0..%d]", idx, len(d.nodes)-1)
		}
		d.activeIdx = idx
	} else {
		found := -1
		for i, n := range d.nodes {
			if strings.EqualFold(n.Raw.Name, selector) {
				found = i
				break
			}
		}
		if found < 0 {
			return config.ParsedNode{}, fmt.Errorf("node %q not found", selector)
		}
		d.activeIdx = found
	}

	node := d.nodes[d.activeIdx]
	if ok, _ := d.tunMgr.Active(); ok {
		d.tunMgr.UpdateBypassHosts(resolveHostIPs(node.Raw.Server))
	}
	log.Printf("[node] switched to [%d] %s (%s)", d.activeIdx, node.Raw.Name, node.Addr())
	return node, nil
}

func (d *Daemon) SetMode(m router.Mode) error {
	d.router.SetMode(m)
	if m == router.ModePAC && d.sysProxySt != "off" {
		_ = d.SetSystemProxy("pac")
	}
	log.Printf("[mode] switched to %s", m)
	return nil
}

func (d *Daemon) SetSystemProxy(state string) error {
	switch strings.ToLower(state) {
	case "on":
		if err := d.sysProxy.Enable(d.cfg.MixedPort, d.cfg.SocksPort, false); err != nil {
			return err
		}
		d.sysProxySt = "on"
	case "pac":
		if err := d.sysProxy.Enable(d.cfg.MixedPort, d.cfg.SocksPort, true); err != nil {
			return err
		}
		d.sysProxySt = "pac"
	case "off":
		if err := d.sysProxy.Restore(); err != nil {
			return err
		}
		d.sysProxySt = "off"
	default:
		return fmt.Errorf("invalid proxy state %q (expected on|pac|off)", state)
	}
	return nil
}

func (d *Daemon) SetTUN(ctx context.Context, enable bool) error {
	if !enable {
		return d.tunMgr.Stop()
	}
	node := d.ActiveNode()
	return d.tunMgr.Start(ctx, resolveHostIPs(node.Raw.Server))
}

func (d *Daemon) Status() Status {
	node := d.ActiveNode()
	tunOn, tunIf := d.tunMgr.Active()
	d.mu.RLock()
	idx := d.activeIdx
	sp := d.sysProxySt
	d.mu.RUnlock()

	return Status{
		PID:           os.Getpid(),
		ActiveNodeIdx: idx,
		ActiveNode:    node.Raw.Name,
		ActiveServer:  node.Addr(),
		Mode:          string(d.router.Mode()),
		MixedPort:     d.cfg.MixedPort,
		SocksPort:     d.cfg.SocksPort,
		SysProxy:      sp,
		TUNActive:     tunOn,
		TUNInterface:  tunIf,
		ActiveConns:   d.activeConns.Load(),
		TotalConns:    d.totalConns.Load(),
	}
}

// --- inbound.OutboundDialer implementation ---

func (d *Daemon) GeneratePAC() string {
	return d.router.GeneratePAC(d.cfg.MixedPort)
}

func (d *Daemon) physControl() protocol.DialControl {
	if ok, _ := d.tunMgr.Active(); ok {
		if idx := d.tunMgr.PhysIfIndex(); idx > 0 {
			return macos.BoundInterfaceControl(idx)
		}
	}
	return nil
}

func (d *Daemon) directResolver() *net.Resolver {
	dnsAddr := d.cfg.DNSDirect
	if dnsAddr == "" {
		dnsAddr = "223.5.5.5:53"
	}
	ctrl := d.physControl()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialer := &net.Dialer{
				Timeout: 3 * time.Second,
				Control: ctrl,
			}
			return dialer.DialContext(ctx, "udp", dnsAddr)
		},
	}
}

func (d *Daemon) resolveFakeHost(host string) (string, error) {
	if d.tunMgr == nil {
		return host, nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return host, nil
	}
	ip = ip.Unmap()
	if dom, ok := d.tunMgr.LookupDomain(ip); ok {
		return dom, nil
	}
	if ip.Is4() {
		a := ip.As4()
		if a[0] == 198 && (a[1] == 18 || a[1] == 19) {
			return "", fmt.Errorf("stale fake-ip %s not found in DNS table", ip)
		}
	}
	return host, nil
}

func (d *Daemon) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	resolvedHost, err := d.resolveFakeHost(host)
	if err != nil {
		if d.verbose {
			log.Printf("[tcp] %s:%d -> DROP (%v)", host, port, err)
		}
		return nil, err
	}
	host = resolvedHost
	act := d.router.Match(host)
	if d.verbose {
		log.Printf("[tcp] %s:%d -> %s", host, port, act)
	}
	switch act {
	case router.ActionReject:
		return nil, errors.New("rejected by rule")
	case router.ActionDirect:
		dialer := &net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
			Control:   d.physControl(),
			Resolver:  d.directResolver(),
		}
		c, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil && d.verbose {
			log.Printf("[tcp] DIRECT %s:%d failed: %v", host, port, err)
		}
		return c, err
	default:
		node := d.ActiveNode()
		c, err := protocol.DialVLESS(ctx, node, host, port, false, d.physControl())
		if err != nil && d.verbose {
			log.Printf("[tcp] PROXY %s:%d failed: %v", host, port, err)
		}
		return c, err
	}
}

func (d *Daemon) DialUDP(ctx context.Context, host string, port uint16) (inbound.UDPConn, error) {
	resolvedHost, err := d.resolveFakeHost(host)
	if err != nil {
		if d.verbose {
			log.Printf("[udp] %s:%d -> DROP (%v)", host, port, err)
		}
		return nil, err
	}
	host = resolvedHost
	act := d.router.Match(host)
	if d.verbose {
		log.Printf("[udp] %s:%d -> %s", host, port, act)
	}
	switch act {
	case router.ActionReject:
		return nil, errors.New("rejected by rule")
	case router.ActionDirect:
		dialer := &net.Dialer{
			Timeout:  5 * time.Second,
			Control:  d.physControl(),
			Resolver: d.directResolver(),
		}
		c, err := dialer.DialContext(ctx, "udp", net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			return nil, err
		}
		return &directUDPConn{Conn: c}, nil
	default:
		node := d.ActiveNode()
		return protocol.DialVLESSUDP(ctx, node, host, port, d.physControl())
	}
}

type directUDPConn struct{ net.Conn }

func (c *directUDPConn) WritePacket(p []byte) error   { _, err := c.Write(p); return err }
func (c *directUDPConn) ReadPacket(b []byte) (int, error) { return c.Read(b) }

func resolveHostIPs(host string) []string {
	if ip := net.ParseIP(host); ip != nil {
		return []string{ip.String()}
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return nil
	}
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}
