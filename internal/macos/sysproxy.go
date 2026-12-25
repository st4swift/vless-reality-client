package macos

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

type ServiceProxyBackup struct {
	Service        string `json:"service"`
	HTTPEnabled    bool   `json:"http_enabled"`
	HTTPServer     string `json:"http_server"`
	HTTPPort       string `json:"http_port"`
	HTTPSEnabled   bool   `json:"https_enabled"`
	HTTPSServer    string `json:"https_server"`
	HTTPSPort      string `json:"https_port"`
	SOCKSEnabled   bool   `json:"socks_enabled"`
	SOCKSServer    string `json:"socks_server"`
	SOCKSPort      string `json:"socks_port"`
	AutoEnabled    bool   `json:"auto_enabled"`
	AutoURL        string `json:"auto_url"`
}

type ProxyBackup struct {
	Services []ServiceProxyBackup `json:"services"`
}

type SysProxyManager struct {
	backupPath string
}

func NewSysProxyManager(stateDir string) *SysProxyManager {
	return &SysProxyManager{
		backupPath: filepath.Join(stateDir, "macos_proxy_backup.json"),
	}
}

func ListActiveNetworkServices() ([]string, error) {
	if runtime.GOOS != "darwin" {
		return nil, nil
	}
	out, err := exec.Command("networksetup", "-listallnetworkservices").Output()
	if err != nil {
		return nil, err
	}
	var services []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "An asterisk") || strings.HasPrefix(line, "*") {
			continue
		}
		services = append(services, line)
	}
	return services, nil
}

func (m *SysProxyManager) backupIfNeeded(services []string) error {
	if _, err := os.Stat(m.backupPath); err == nil {
		return nil // already backed up
	}
	if err := os.MkdirAll(filepath.Dir(m.backupPath), 0755); err != nil {
		return err
	}
	var b ProxyBackup
	for _, svc := range services {
		sb := ServiceProxyBackup{Service: svc}
		sb.HTTPEnabled, sb.HTTPServer, sb.HTTPPort = queryProxy("getwebproxy", svc)
		sb.HTTPSEnabled, sb.HTTPSServer, sb.HTTPSPort = queryProxy("getsecurewebproxy", svc)
		sb.SOCKSEnabled, sb.SOCKSServer, sb.SOCKSPort = queryProxy("getsocksfirewallproxy", svc)
		sb.AutoEnabled, sb.AutoURL = queryAutoProxy(svc)
		b.Services = append(b.Services, sb)
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(m.backupPath, data, 0600)
}

func (m *SysProxyManager) Enable(mixedPort, socksPort int, pacMode bool) error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	services, err := ListActiveNetworkServices()
	if err != nil {
		return fmt.Errorf("list network services: %w", err)
	}
	if err := m.backupIfNeeded(services); err != nil {
		return fmt.Errorf("backup proxy settings: %w", err)
	}

	mp := strconv.Itoa(mixedPort)
	sp := strconv.Itoa(socksPort)
	if socksPort <= 0 {
		sp = mp
	}
	pacURL := fmt.Sprintf("http://127.0.0.1:%d/proxy.pac", mixedPort)

	for _, svc := range services {
		if pacMode {
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setsocksfirewallproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setautoproxyurl", svc, pacURL).Run()
			_ = exec.Command("networksetup", "-setautoproxystate", svc, "on").Run()
		} else {
			_ = exec.Command("networksetup", "-setautoproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setwebproxy", svc, "127.0.0.1", mp).Run()
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "on").Run()
			_ = exec.Command("networksetup", "-setsecurewebproxy", svc, "127.0.0.1", mp).Run()
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "on").Run()
			_ = exec.Command("networksetup", "-setsocksfirewallproxy", svc, "127.0.0.1", sp).Run()
			_ = exec.Command("networksetup", "-setsocksfirewallproxystate", svc, "on").Run()
		}
		_ = exec.Command("networksetup", "-setproxybypassdomains", svc,
			"127.0.0.1", "localhost", "*.local", "169.254/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16").Run()
	}

	// Inject launchctl GUI environment variables for Electron / gRPC apps
	httpURL := fmt.Sprintf("http://127.0.0.1:%d", mixedPort)
	socksURL := fmt.Sprintf("socks5h://127.0.0.1:%s", sp)
	setLaunchctlEnv("HTTP_PROXY", httpURL)
	setLaunchctlEnv("HTTPS_PROXY", httpURL)
	setLaunchctlEnv("http_proxy", httpURL)
	setLaunchctlEnv("https_proxy", httpURL)
	setLaunchctlEnv("ALL_PROXY", socksURL)
	setLaunchctlEnv("all_proxy", socksURL)
	setLaunchctlEnv("grpc_proxy", httpURL)
	return nil
}

func (m *SysProxyManager) Restore() error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	unsetLaunchctlEnv("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy", "grpc_proxy")

	data, err := os.ReadFile(m.backupPath)
	if err != nil {
		// No backup file: turn off proxies on all active services cleanly
		services, _ := ListActiveNetworkServices()
		for _, svc := range services {
			_ = exec.Command("networksetup", "-setwebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setsecurewebproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setsocksfirewallproxystate", svc, "off").Run()
			_ = exec.Command("networksetup", "-setautoproxystate", svc, "off").Run()
		}
		return nil
	}

	var b ProxyBackup
	if err := json.Unmarshal(data, &b); err == nil {
		for _, sb := range b.Services {
			if sb.HTTPEnabled && sb.HTTPServer != "" {
				_ = exec.Command("networksetup", "-setwebproxy", sb.Service, sb.HTTPServer, sb.HTTPPort).Run()
				_ = exec.Command("networksetup", "-setwebproxystate", sb.Service, "on").Run()
			} else {
				_ = exec.Command("networksetup", "-setwebproxystate", sb.Service, "off").Run()
			}
			if sb.HTTPSEnabled && sb.HTTPSServer != "" {
				_ = exec.Command("networksetup", "-setsecurewebproxy", sb.Service, sb.HTTPSServer, sb.HTTPSPort).Run()
				_ = exec.Command("networksetup", "-setsecurewebproxystate", sb.Service, "on").Run()
			} else {
				_ = exec.Command("networksetup", "-setsecurewebproxystate", sb.Service, "off").Run()
			}
			if sb.SOCKSEnabled && sb.SOCKSServer != "" {
				_ = exec.Command("networksetup", "-setsocksfirewallproxy", sb.Service, sb.SOCKSServer, sb.SOCKSPort).Run()
				_ = exec.Command("networksetup", "-setsocksfirewallproxystate", sb.Service, "on").Run()
			} else {
				_ = exec.Command("networksetup", "-setsocksfirewallproxystate", sb.Service, "off").Run()
			}
			if sb.AutoEnabled && sb.AutoURL != "" {
				_ = exec.Command("networksetup", "-setautoproxyurl", sb.Service, sb.AutoURL).Run()
				_ = exec.Command("networksetup", "-setautoproxystate", sb.Service, "on").Run()
			} else {
				_ = exec.Command("networksetup", "-setautoproxystate", sb.Service, "off").Run()
			}
		}
	}
	_ = os.Remove(m.backupPath)
	return nil
}

func queryProxy(flag, svc string) (enabled bool, server, port string) {
	out, err := exec.Command("networksetup", "-"+flag, svc).Output()
	if err != nil {
		return false, "", ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Enabled:") {
			enabled = strings.Contains(strings.ToLower(line), "yes")
		} else if strings.HasPrefix(line, "Server:") {
			server = strings.TrimSpace(strings.TrimPrefix(line, "Server:"))
		} else if strings.HasPrefix(line, "Port:") {
			port = strings.TrimSpace(strings.TrimPrefix(line, "Port:"))
		}
	}
	return enabled, server, port
}

func queryAutoProxy(svc string) (enabled bool, autoURL string) {
	out, err := exec.Command("networksetup", "-getautoproxyurl", svc).Output()
	if err != nil {
		return false, ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Enabled:") {
			enabled = strings.Contains(strings.ToLower(line), "yes")
		} else if strings.HasPrefix(line, "URL:") {
			autoURL = strings.TrimSpace(strings.TrimPrefix(line, "URL:"))
			if autoURL == "(null)" {
				autoURL = ""
			}
		}
	}
	return enabled, autoURL
}

func setLaunchctlEnv(k, v string) {
	if os.Geteuid() == 0 {
		if uid := os.Getenv("SUDO_UID"); uid != "" {
			_ = exec.Command("launchctl", "asuser", uid, "launchctl", "setenv", k, v).Run()
			return
		}
	}
	_ = exec.Command("launchctl", "setenv", k, v).Run()
}

func unsetLaunchctlEnv(keys ...string) {
	uid := ""
	if os.Geteuid() == 0 {
		uid = os.Getenv("SUDO_UID")
	}
	for _, k := range keys {
		if uid != "" {
			_ = exec.Command("launchctl", "asuser", uid, "launchctl", "unsetenv", k).Run()
		} else {
			_ = exec.Command("launchctl", "unsetenv", k).Run()
		}
	}
}
