package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"vless-reality-client/internal/config"
	"vless-reality-client/internal/daemon"
	"vless-reality-client/internal/macos"
)

const appVersion = "1.0.0"

func defaultStateDir() string {
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" {
			if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
				return filepath.Join(u.HomeDir, ".vless-mac")
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".vless-mac")
	}
	return "/tmp/.vless-mac"
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "-h", "--help", "help":
		printUsage()
	case "-V", "--version", "version":
		fmt.Printf("vless-mac %s (VLESS + REALITY + Vision client for macOS)\n", appVersion)
	case "run":
		if err := cmdRun(args); err != nil {
			log.Fatalf("run: %v", err)
		}
	case "start":
		if err := cmdStart(args); err != nil {
			log.Fatalf("start: %v", err)
		}
	case "stop":
		if err := cmdStop(args); err != nil {
			log.Fatalf("stop: %v", err)
		}
	case "status":
		if err := cmdStatus(args); err != nil {
			log.Fatalf("status: %v", err)
		}
	case "node":
		if err := cmdNode(args); err != nil {
			log.Fatalf("node: %v", err)
		}
	case "mode":
		if err := cmdSimpleControl("mode", args); err != nil {
			log.Fatalf("mode: %v", err)
		}
	case "proxy":
		if err := cmdProxy(args); err != nil {
			log.Fatalf("proxy: %v", err)
		}
	case "tun":
		if err := cmdSimpleControl("tun", args); err != nil {
			log.Fatalf("tun: %v", err)
		}
	case "import":
		if err := cmdImport(args); err != nil {
			log.Fatalf("import: %v", err)
		}
	case "launch":
		if err := cmdLaunch(args); err != nil {
			log.Fatalf("launch: %v", err)
		}
	case "test":
		if err := cmdTest(args); err != nil {
			log.Fatalf("test: %v", err)
		}
	case "service":
		if err := cmdService(args); err != nil {
			log.Fatalf("service: %v", err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", sub)
		printUsage()
		os.Exit(1)
	}
}

type runOptions struct {
	cfgPath   string
	uri       string
	node      string
	mixedPort int
	socksPort int
	mode      string
	sysProxy  bool
	pac       bool
	tun       bool
	allowLAN  bool
	stateDir  string
	verbose   bool
}

func parseRunFlags(name string, args []string) (*runOptions, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	o := &runOptions{}
	fs.StringVar(&o.cfgPath, "c", "", "config JSON path")
	fs.StringVar(&o.cfgPath, "config", "", "config JSON path")
	fs.StringVar(&o.uri, "u", "", "vless:// URI")
	fs.StringVar(&o.uri, "uri", "", "vless:// URI")
	fs.StringVar(&o.node, "node", "", "initial server node (index or name)")
	fs.IntVar(&o.mixedPort, "l", -1, "local mixed port")
	fs.IntVar(&o.mixedPort, "mixed-port", -1, "local mixed port")
	fs.IntVar(&o.socksPort, "S", -1, "local SOCKS5 port")
	fs.IntVar(&o.socksPort, "socks-port", -1, "local SOCKS5 port")
	fs.StringVar(&o.mode, "mode", "", "routing mode: global|rule|pac|direct")
	fs.BoolVar(&o.sysProxy, "system-proxy", false, "enable macOS system proxy")
	fs.BoolVar(&o.pac, "pac", false, "enable macOS PAC system proxy")
	fs.BoolVar(&o.tun, "tun", false, "enable macOS utun transparent proxy (requires sudo)")
	fs.BoolVar(&o.allowLAN, "allow-lan", false, "allow LAN connections")
	fs.StringVar(&o.stateDir, "state-dir", defaultStateDir(), "state directory")
	fs.BoolVar(&o.verbose, "v", false, "verbose debug logs")
	fs.BoolVar(&o.verbose, "verbose", false, "verbose debug logs")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	return o, nil
}

func loadConfigFromOpts(o *runOptions) (*config.Config, error) {
	var cfg *config.Config
	var err error

	if o.uri != "" {
		node, perr := config.ParseVLESSURI(o.uri)
		if perr != nil {
			return nil, perr
		}
		cfg = config.DefaultConfig()
		cfg.Name = node.Name
		cfg.Server = node.Server
		cfg.ServerPort = node.ServerPort
		cfg.UUID = node.UUID
		cfg.Flow = node.Flow
		cfg.SNI = node.SNI
		cfg.PublicKey = node.PublicKey
		cfg.ShortID = node.ShortID
		cfg.Fingerprint = node.Fingerprint
	} else {
		path := o.cfgPath
		if path == "" {
			if _, err := os.Stat("config.json"); err == nil {
				path = "config.json"
			} else {
				path = filepath.Join(o.stateDir, "config.json")
			}
		}
		cfg, err = config.Load(path)
		if err != nil {
			return nil, err
		}
	}

	if o.mixedPort >= 0 {
		cfg.MixedPort = o.mixedPort
	}
	if o.socksPort >= 0 {
		cfg.SocksPort = o.socksPort
	}
	if o.mode != "" {
		cfg.Mode = o.mode
	}
	if o.sysProxy {
		cfg.SystemProxy = true
	}
	if o.pac {
		cfg.PAC = true
	}
	if o.tun {
		cfg.TUN = true
	}
	if o.allowLAN {
		cfg.AllowLAN = true
	}
	return cfg, nil
}

func cmdRun(args []string) error {
	o, err := parseRunFlags("run", args)
	if err != nil {
		return err
	}
	cfg, err := loadConfigFromOpts(o)
	if err != nil {
		return err
	}
	d, err := daemon.New(cfg, o.stateDir, o.verbose)
	if err != nil {
		return err
	}
	if o.node != "" {
		if _, err := d.SelectNode(o.node); err != nil {
			return err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return d.Run(ctx)
}

func cmdStart(args []string) error {
	o, err := parseRunFlags("start", args)
	if err != nil {
		return err
	}
	if resp, err := daemon.SendControl(o.stateDir, daemon.ControlRequest{Action: "status"}); err == nil && resp.OK {
		return fmt.Errorf("vless-mac is already running (pid=%d)", resp.Status.PID)
	}
	if err := os.MkdirAll(o.stateDir, 0755); err != nil {
		return err
	}
	logPath := filepath.Join(o.stateDir, "vless-mac.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}

	exe, err := os.Executable()
	if err != nil {
		return err
	}
	childArgs := append([]string{"run"}, args...)
	cmd := exec.Command(exe, childArgs...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}

	// Wait briefly until control.sock becomes reachable
	for i := 0; i < 30; i++ {
		time.Sleep(150 * time.Millisecond)
		if resp, err := daemon.SendControl(o.stateDir, daemon.ControlRequest{Action: "status"}); err == nil && resp.OK {
			fmt.Printf("Started vless-mac (pid=%d, node=%s, mode=%s, mixed=:%d, tun=%v)\n",
				resp.Status.PID, resp.Status.ActiveNode, resp.Status.Mode, resp.Status.MixedPort, resp.Status.TUNActive)
			fmt.Printf("Log: %s\n", logPath)
			return nil
		}
	}
	return fmt.Errorf("daemon started (pid=%d) but did not respond on control socket; check %s", cmd.Process.Pid, logPath)
}

func cmdStop(args []string) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	_ = fs.Parse(args)

	resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "stop"})
	if err != nil {
		// Fallback: clean up any leftover macOS system proxy backup
		_ = macos.NewSysProxyManager(*stateDir).Restore()
		fmt.Println("vless-mac is not running (restored any leftover system proxy settings)")
		return nil
	}
	fmt.Println(resp.Message)
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	_ = fs.Parse(args)

	resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "status"})
	if err != nil {
		return fmt.Errorf("not running (%w)", err)
	}
	st := resp.Status
	fmt.Printf("PID          : %d\n", st.PID)
	fmt.Printf("Active Node  : [%d] %s (%s)\n", st.ActiveNodeIdx, st.ActiveNode, st.ActiveServer)
	fmt.Printf("Mode         : %s\n", st.Mode)
	fmt.Printf("Mixed Port   : %d\n", st.MixedPort)
	fmt.Printf("SOCKS5 Port  : %d\n", st.SocksPort)
	fmt.Printf("System Proxy : %s\n", st.SysProxy)
	fmt.Printf("TUN          : %v (%s)\n", st.TUNActive, st.TUNInterface)
	fmt.Printf("Connections  : active=%d, total=%d\n", st.ActiveConns, st.TotalConns)
	return nil
}

func cmdNode(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vless-mac node <list|use <index|name>> [--state-dir dir]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("node", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	_ = fs.Parse(args[1:])

	switch sub {
	case "list":
		resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "node_list"})
		if err != nil {
			return err
		}
		fmt.Println(resp.Message)
		return nil
	case "use":
		if fs.NArg() < 1 {
			return fmt.Errorf("usage: vless-mac node use <index|name>")
		}
		resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "node_use", Arg: fs.Arg(0)})
		if err != nil {
			return err
		}
		if !resp.OK {
			return fmt.Errorf("%s", resp.Message)
		}
		fmt.Println(resp.Message)
		return nil
	default:
		return fmt.Errorf("unknown node subcommand: %s", sub)
	}
}

func cmdSimpleControl(action string, args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vless-mac %s <value> [--state-dir dir]", action)
	}
	val := args[0]
	fs := flag.NewFlagSet(action, flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	_ = fs.Parse(args[1:])

	resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: action, Arg: val})
	if err != nil {
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Message)
	}
	fmt.Println(resp.Message)
	return nil
}

func cmdProxy(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vless-mac proxy <on|pac|off> [--state-dir dir]")
	}
	val := args[0]
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	_ = fs.Parse(args[1:])

	resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "proxy", Arg: val})
	if err != nil {
		if strings.EqualFold(val, "off") {
			_ = macos.NewSysProxyManager(*stateDir).Restore()
			fmt.Println("system proxy restored (daemon not running)")
			return nil
		}
		return err
	}
	if !resp.OK {
		return fmt.Errorf("%s", resp.Message)
	}
	fmt.Println(resp.Message)
	return nil
}

func cmdImport(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vless-mac import 'vless://...' [-c config.json]")
	}
	rawURI := args[0]
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	cfgPath := fs.String("c", "config.json", "output config JSON path")
	_ = fs.Parse(args[1:])

	node, err := config.ParseVLESSURI(rawURI)
	if err != nil {
		return err
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		cfg = config.DefaultConfig()
		cfg.Name = node.Name
		cfg.Server = node.Server
		cfg.ServerPort = node.ServerPort
		cfg.UUID = node.UUID
		cfg.Flow = node.Flow
		cfg.SNI = node.SNI
		cfg.PublicKey = node.PublicKey
		cfg.ShortID = node.ShortID
		cfg.Fingerprint = node.Fingerprint
	} else if cfg.Server == "" {
		cfg.Name = node.Name
		cfg.Server = node.Server
		cfg.ServerPort = node.ServerPort
		cfg.UUID = node.UUID
		cfg.Flow = node.Flow
		cfg.SNI = node.SNI
		cfg.PublicKey = node.PublicKey
		cfg.ShortID = node.ShortID
		cfg.Fingerprint = node.Fingerprint
	} else {
		cfg.Servers = append(cfg.Servers, node)
	}

	if err := config.Save(*cfgPath, cfg); err != nil {
		return err
	}
	fmt.Printf("Imported node %q (%s:%d, sni=%s, flow=%s) -> %s\n",
		node.Name, node.Server, node.ServerPort, node.SNI, node.Flow, *cfgPath)
	return nil
}

func cmdLaunch(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vless-mac launch <AppName> [--restart] [--new] [--system-proxy]")
	}
	appName := args[0]
	fs := flag.NewFlagSet("launch", flag.ContinueOnError)
	restart := fs.Bool("restart", false, "restart running app")
	restartShort := fs.Bool("r", false, "restart running app")
	newInst := fs.Bool("new", false, "open new instance")
	sysProxy := fs.Bool("system-proxy", false, "ensure system proxy enabled")
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	_ = fs.Parse(args[1:])

	mixedPort, socksPort := 7890, 1080
	if resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "status"}); err == nil && resp.OK {
		mixedPort = resp.Status.MixedPort
		socksPort = resp.Status.SocksPort
		if *sysProxy {
			_, _ = daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "proxy", Arg: "on"})
		}
	}
	return macos.LaunchApp(appName, mixedPort, socksPort, *restart || *restartShort, *newInst)
}

func cmdTest(args []string) error {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	_ = fs.Parse(args)

	mixedPort := 7890
	if resp, err := daemon.SendControl(*stateDir, daemon.ControlRequest{Action: "status"}); err == nil && resp.OK {
		mixedPort = resp.Status.MixedPort
	}

	targets := fs.Args()
	if len(targets) == 0 {
		targets = []string{"https://www.google.com/generate_204", "https://example.com"}
	}

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", mixedPort))
	client := &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	for _, t := range targets {
		start := time.Now()
		resp, err := client.Get(t)
		if err != nil {
			fmt.Printf("FAIL  %-40s  %v\n", t, err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		fmt.Printf("PASS  %-40s  HTTP %d (%dms)\n", t, resp.StatusCode, time.Since(start).Milliseconds())
	}
	return nil
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vless-mac service <install|uninstall> [-c config.json] [--system-proxy] [--pac] [--mode rule]")
	}
	sub := args[0]
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	cfgPath := fs.String("c", "config.json", "config JSON path")
	stateDir := fs.String("state-dir", defaultStateDir(), "state directory")
	mode := fs.String("mode", "rule", "initial mode")
	sysProxy := fs.Bool("system-proxy", false, "enable system proxy on login")
	pac := fs.Bool("pac", false, "enable PAC proxy on login")
	_ = fs.Parse(args[1:])

	switch sub {
	case "install":
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err := macos.InstallLaunchAgent(exe, *cfgPath, *stateDir, *mode, *sysProxy, *pac); err != nil {
			return err
		}
		fmt.Println("Installed and loaded macOS LaunchAgent (com.vless-mac.agent)")
		return nil
	case "uninstall":
		if err := macos.UninstallLaunchAgent(); err != nil {
			return err
		}
		fmt.Println("Uninstalled macOS LaunchAgent (com.vless-mac.agent)")
		return nil
	default:
		return fmt.Errorf("unknown service subcommand: %s", sub)
	}
}

func printUsage() {
	fmt.Println(`vless-mac — Native macOS VLESS + REALITY + Vision CLI Client (Go)

Usage:
  vless-mac <command> [flags]

Commands:
  run       Run in foreground (Ctrl+C restores system proxy / TUN / DNS)
  start     Start background daemon
  stop      Stop background daemon and restore macOS proxy/DNS/routes
  status    Show daemon status, active node, ports, TUN, and connections
  node      Manage nodes: 'node list' | 'node use <index|name>'
  mode      Hot-switch mode: 'mode <global|rule|pac|direct>'
  proxy     Hot-toggle macOS system proxy: 'proxy <on|pac|off>'
  tun       Hot-toggle macOS utun transparent proxy: 'tun <on|off>'
  import    Import a vless:// URI into config.json
  launch    Launch/restart a macOS .app with proxy env injected
  test      Test connectivity through the local proxy
  service   Install/uninstall macOS LaunchAgent auto-start

Common flags for run/start:
  -c, --config <path>     JSON config file (default ./config.json or ~/.vless-mac/config.json)
  -u, --uri <vless://...> Run directly from a vless:// URI
  --node <index|name>     Select initial server node by index or name
  -l, --mixed-port <port> Local mixed HTTP/SOCKS5/PAC port (default 7890)
  -S, --socks-port <port> Standalone SOCKS5 TCP/UDP port (default 1080)
  --mode <mode>           global | rule | pac | direct
  --system-proxy          Configure macOS system proxy & launchctl env
  --pac                   Configure macOS PAC system proxy
  --tun                   Enable macOS utun + Fake-IP DNS (requires sudo)
  --allow-lan             Listen on 0.0.0.0 / :: instead of loopback
  --state-dir <dir>       State directory (default ~/.vless-mac)
  -v, --verbose           Enable debug logging`)
}
