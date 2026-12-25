package macos

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// LaunchApp starts or restarts a macOS .app bundle with proxy environment variables injected.
func LaunchApp(appName string, mixedPort, socksPort int, restart, newInstance bool) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("launch is only supported on macOS")
	}
	if socksPort <= 0 {
		socksPort = mixedPort
	}

	if restart {
		pattern := fmt.Sprintf("/%s.app/Contents/", strings.TrimSuffix(appName, ".app"))
		_ = exec.Command("pkill", "-f", pattern).Run()
		time.Sleep(600 * time.Millisecond)
	}

	httpURL := fmt.Sprintf("http://127.0.0.1:%d", mixedPort)
	socksURL := fmt.Sprintf("socks5h://127.0.0.1:%d", socksPort)

	args := []string{}
	if newInstance {
		args = append(args, "-n")
	}
	args = append(args, "-a", appName, "--args", fmt.Sprintf("--proxy-server=%s", httpURL))

	cmd := exec.Command("open", args...)
	cmd.Env = append(os.Environ(),
		"HTTP_PROXY="+httpURL,
		"HTTPS_PROXY="+httpURL,
		"http_proxy="+httpURL,
		"https_proxy="+httpURL,
		"ALL_PROXY="+socksURL,
		"all_proxy="+socksURL,
		"grpc_proxy="+httpURL,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("open %s failed: %w (%s)", appName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

const launchAgentLabel = "com.vless-mac.agent"

func launchAgentPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist"), nil
}

// InstallLaunchAgent installs a macOS user LaunchAgent for auto-start at login.
func InstallLaunchAgent(binPath, cfgPath, stateDir, mode string, sysProxy, pac bool) error {
	if runtime.GOOS != "darwin" {
		return fmt.Errorf("LaunchAgent is only supported on macOS")
	}
	plistPath, err := launchAgentPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0755); err != nil {
		return err
	}
	absBin, _ := filepath.Abs(binPath)
	absCfg, _ := filepath.Abs(cfgPath)

	args := []string{absBin, "run", "-c", absCfg, "--state-dir", stateDir, "--mode", mode}
	if pac {
		args = append(args, "--pac")
	} else if sysProxy {
		args = append(args, "--system-proxy")
	}

	var argXML strings.Builder
	for _, a := range args {
		fmt.Fprintf(&argXML, "    <string>%s</string>\n", a)
	}

	logPath := filepath.Join(stateDir, "vless-mac.log")
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
%s  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>%s</string>
  <key>StandardErrorPath</key>
  <string>%s</string>
</dict>
</plist>
`, launchAgentLabel, argXML.String(), logPath, logPath)

	if err := os.WriteFile(plistPath, []byte(plist), 0644); err != nil {
		return err
	}
	_ = exec.Command("launchctl", "unload", plistPath).Run()
	if out, err := exec.Command("launchctl", "load", "-w", plistPath).CombinedOutput(); err != nil {
		return fmt.Errorf("launchctl load failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func UninstallLaunchAgent() error {
	if runtime.GOOS != "darwin" {
		return nil
	}
	plistPath, err := launchAgentPath()
	if err != nil {
		return err
	}
	_ = exec.Command("launchctl", "unload", "-w", plistPath).Run()
	if err := os.Remove(plistPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
