package router

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
)

type Action int

const (
	ActionProxy Action = iota
	ActionDirect
	ActionReject
)

func (a Action) String() string {
	switch a {
	case ActionProxy:
		return "PROXY"
	case ActionDirect:
		return "DIRECT"
	case ActionReject:
		return "REJECT"
	default:
		return "PROXY"
	}
}

type Mode string

const (
	ModeGlobal Mode = "global"
	ModeRule   Mode = "rule"
	ModePAC    Mode = "pac"
	ModeDirect Mode = "direct"
)

func ParseMode(s string) (Mode, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "global":
		return ModeGlobal, true
	case "rule":
		return ModeRule, true
	case "pac":
		return ModePAC, true
	case "direct":
		return ModeDirect, true
	default:
		return "", false
	}
}

type ruleKind int

const (
	ruleDomain ruleKind = iota
	ruleDomainSuffix
	ruleDomainKeyword
	ruleIPCIDR
	ruleFinal
)

type Rule struct {
	kind   ruleKind
	value  string
	prefix netip.Prefix
	action Action
}

type Router struct {
	mu    sync.RWMutex
	mode  Mode
	rules []Rule
}

func New(mode Mode, rawRules []string) *Router {
	if mode == "" {
		mode = ModeRule
	}
	parsed := make([]Rule, 0, len(rawRules))
	for _, line := range rawRules {
		if r, ok := parseRule(line); ok {
			parsed = append(parsed, r)
		}
	}
	return &Router{
		mode:  mode,
		rules: parsed,
	}
}

func parseRule(line string) (Rule, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return Rule{}, false
	}
	parts := strings.Split(line, ",")
	if len(parts) < 2 {
		return Rule{}, false
	}
	kindStr := strings.ToUpper(strings.TrimSpace(parts[0]))
	parseAct := func(s string) Action {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "DIRECT":
			return ActionDirect
		case "REJECT":
			return ActionReject
		default:
			return ActionProxy
		}
	}

	if kindStr == "FINAL" || kindStr == "MATCH" {
		return Rule{kind: ruleFinal, action: parseAct(parts[1])}, true
	}
	if len(parts) < 3 {
		return Rule{}, false
	}
	val := strings.ToLower(strings.TrimSpace(parts[1]))
	act := parseAct(parts[2])

	switch kindStr {
	case "DOMAIN":
		return Rule{kind: ruleDomain, value: val, action: act}, true
	case "DOMAIN-SUFFIX":
		return Rule{kind: ruleDomainSuffix, value: strings.TrimPrefix(val, "."), action: act}, true
	case "DOMAIN-KEYWORD":
		return Rule{kind: ruleDomainKeyword, value: val, action: act}, true
	case "IP-CIDR", "IP-CIDR6":
		pfx, err := netip.ParsePrefix(val)
		if err != nil {
			return Rule{}, false
		}
		return Rule{kind: ruleIPCIDR, prefix: pfx, action: act}, true
	default:
		return Rule{}, false
	}
}

func (r *Router) Mode() Mode {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.mode
}

func (r *Router) SetMode(m Mode) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.mode = m
}

func (r *Router) Match(host string) Action {
	r.mu.RLock()
	mode := r.mode
	rules := r.rules
	r.mu.RUnlock()

	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ActionDirect
	}

	// Always keep loopback and local LAN direct.
	if host == "localhost" || strings.HasSuffix(host, ".local") {
		return ActionDirect
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsPrivate() {
			return ActionDirect
		}
		if mode == ModeDirect {
			return ActionDirect
		}
		if mode == ModeGlobal {
			return ActionProxy
		}
		for _, rule := range rules {
			switch rule.kind {
			case ruleIPCIDR:
				if rule.prefix.Contains(ip) {
					return rule.action
				}
			case ruleFinal:
				return rule.action
			}
		}
		return ActionProxy
	}

	switch mode {
	case ModeDirect:
		return ActionDirect
	case ModeGlobal:
		return ActionProxy
	}

	for _, rule := range rules {
		switch rule.kind {
		case ruleDomain:
			if host == rule.value {
				return rule.action
			}
		case ruleDomainSuffix:
			if host == rule.value || strings.HasSuffix(host, "."+rule.value) {
				return rule.action
			}
		case ruleDomainKeyword:
			if strings.Contains(host, rule.value) {
				return rule.action
			}
		case ruleFinal:
			return rule.action
		}
	}
	return ActionProxy
}

// GeneratePAC builds a dynamic proxy.pac script reflecting the current rules and local mixed port.
func (r *Router) GeneratePAC(mixedPort int) string {
	r.mu.RLock()
	mode := r.mode
	rules := r.rules
	r.mu.RUnlock()

	proxyExpr := fmt.Sprintf("PROXY 127.0.0.1:%d; SOCKS5 127.0.0.1:%d; DIRECT", mixedPort, mixedPort)
	if mode == ModeDirect {
		return "function FindProxyForURL(url, host) { return \"DIRECT\"; }\n"
	}
	if mode == ModeGlobal {
		return fmt.Sprintf(`function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || host === "localhost" || shExpMatch(host, "*.local") ||
      isInNet(host, "127.0.0.0", "255.0.0.0") || isInNet(host, "10.0.0.0", "255.0.0.0") ||
      isInNet(host, "192.168.0.0", "255.255.0.0") || isInNet(host, "172.16.0.0", "255.240.0.0")) {
    return "DIRECT";
  }
  return "%s";
}
`, proxyExpr)
	}

	var b strings.Builder
	b.WriteString("function FindProxyForURL(url, host) {\n")
	b.WriteString("  host = host.toLowerCase();\n")
	b.WriteString("  if (isPlainHostName(host) || host === \"localhost\" || shExpMatch(host, \"*.local\") ||\n")
	b.WriteString("      isInNet(host, \"127.0.0.0\", \"255.0.0.0\") || isInNet(host, \"10.0.0.0\", \"255.0.0.0\") ||\n")
	b.WriteString("      isInNet(host, \"192.168.0.0\", \"255.255.0.0\") || isInNet(host, \"172.16.0.0\", \"255.240.0.0\")) {\n")
	b.WriteString("    return \"DIRECT\";\n  }\n")

	finalAction := ActionProxy
	for _, rule := range rules {
		ret := proxyExpr
		if rule.action == ActionDirect {
			ret = "DIRECT"
		} else if rule.action == ActionReject {
			ret = "PROXY 127.0.0.1:0"
		}
		switch rule.kind {
		case ruleDomain:
			fmt.Fprintf(&b, "  if (host === %q) return %q;\n", rule.value, ret)
		case ruleDomainSuffix:
			fmt.Fprintf(&b, "  if (host === %q || dnsDomainIs(host, %q)) return %q;\n", rule.value, "."+rule.value, ret)
		case ruleDomainKeyword:
			fmt.Fprintf(&b, "  if (host.indexOf(%q) !== -1) return %q;\n", rule.value, ret)
		case ruleFinal:
			finalAction = rule.action
		}
	}

	if finalAction == ActionDirect {
		b.WriteString("  return \"DIRECT\";\n}\n")
	} else {
		fmt.Fprintf(&b, "  return %q;\n}\n", proxyExpr)
	}
	return b.String()
}
