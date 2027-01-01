package config

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

type ServerNode struct {
	Name          string `json:"name"`
	Server        string `json:"server"`
	ServerPort    int    `json:"server_port"`
	UUID          string `json:"uuid"`
	Flow          string `json:"flow,omitempty"`
	SNI           string `json:"sni"`
	PublicKey     string `json:"public_key"`
	ShortID       string `json:"short_id,omitempty"`
	MLDSA65Verify string `json:"mldsa65_verify,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`
}

type ParsedNode struct {
	Raw           ServerNode
	UUIDBytes     [16]byte
	PubKey        []byte
	MLDSA65Verify []byte
	ShortID       [8]byte
	ShortIDLen    int
}

type Config struct {
	// Primary server fields (compatible with ss2022 flat top-level + servers[] layout)
	Name          string `json:"name,omitempty"`
	Server        string `json:"server,omitempty"`
	ServerPort    int    `json:"server_port,omitempty"`
	UUID          string `json:"uuid,omitempty"`
	Flow          string `json:"flow,omitempty"`
	SNI           string `json:"sni,omitempty"`
	PublicKey     string `json:"public_key,omitempty"`
	ShortID       string `json:"short_id,omitempty"`
	MLDSA65Verify string `json:"mldsa65_verify,omitempty"`
	Fingerprint   string `json:"fingerprint,omitempty"`

	// Local inbound & routing settings
	LocalAddress      string       `json:"local_address,omitempty"`
	MixedPort         int          `json:"mixed_port,omitempty"`
	SocksPort         int          `json:"socks_port,omitempty"`
	AllowLAN          bool         `json:"allow_lan,omitempty"`
	EnableIPv6Inbound bool         `json:"enable_ipv6_inbound,omitempty"`
	Mode              string       `json:"mode,omitempty"`
	SystemProxy       bool         `json:"system_proxy,omitempty"`
	PAC               bool         `json:"pac,omitempty"`
	TUN               bool         `json:"tun,omitempty"`
	DNSRemote         string       `json:"dns_remote,omitempty"`
	DNSDirect         string       `json:"dns_direct,omitempty"`
	Servers           []ServerNode `json:"servers,omitempty"`
	Rules             []string     `json:"rules,omitempty"`
}

func DefaultConfig() *Config {
	return &Config{
		LocalAddress:      "127.0.0.1",
		MixedPort:         7890,
		SocksPort:         1080,
		EnableIPv6Inbound: true,
		Mode:              "rule",
		DNSRemote:         "8.8.8.8:53",
		DNSDirect:         "223.5.5.5:53",
		Rules: []string{
			"DOMAIN-SUFFIX,cn,DIRECT",
			"IP-CIDR,192.168.0.0/16,DIRECT",
			"IP-CIDR,10.0.0.0/8,DIRECT",
			"IP-CIDR,172.16.0.0/12,DIRECT",
			"FINAL,PROXY",
		},
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig()
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	if cfg.LocalAddress == "" {
		cfg.LocalAddress = "127.0.0.1"
	}
	if cfg.DNSRemote == "" {
		cfg.DNSRemote = "8.8.8.8:53"
	}
	if cfg.DNSDirect == "" {
		cfg.DNSDirect = "223.5.5.5:53"
	}
	if cfg.Mode == "" {
		cfg.Mode = "rule"
	}
	return cfg, nil
}

func Save(path string, cfg *Config) error {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (c *Config) AllNodes() ([]ParsedNode, error) {
	var rawNodes []ServerNode
	if c.Server != "" {
		name := c.Name
		if name == "" {
			name = "primary"
		}
		rawNodes = append(rawNodes, ServerNode{
			Name:          name,
			Server:        c.Server,
			ServerPort:    c.ServerPort,
			UUID:          c.UUID,
			Flow:          c.Flow,
			SNI:           c.SNI,
			PublicKey:     c.PublicKey,
			ShortID:       c.ShortID,
			MLDSA65Verify: c.MLDSA65Verify,
			Fingerprint:   c.Fingerprint,
		})
	}
	rawNodes = append(rawNodes, c.Servers...)
	if len(rawNodes) == 0 {
		return nil, errors.New("no server nodes configured")
	}

	out := make([]ParsedNode, 0, len(rawNodes))
	for i, n := range rawNodes {
		if n.Name == "" {
			n.Name = fmt.Sprintf("node-%d", i)
		}
		if n.ServerPort == 0 {
			n.ServerPort = 443
		}
		if n.Fingerprint == "" {
			n.Fingerprint = "chrome"
		}
		pn, err := ParseNode(n)
		if err != nil {
			return nil, fmt.Errorf("node[%d] (%s): %w", i, n.Name, err)
		}
		out = append(out, pn)
	}
	return out, nil
}

func ParseNode(n ServerNode) (ParsedNode, error) {
	var pn ParsedNode
	pn.Raw = n
	if n.Server == "" {
		return pn, errors.New("server host is required")
	}
	if n.ServerPort <= 0 || n.ServerPort > 65535 {
		return pn, fmt.Errorf("invalid server_port: %d", n.ServerPort)
	}
	if n.SNI == "" {
		return pn, errors.New("sni is required for REALITY")
	}
	u, err := ParseUUID(n.UUID)
	if err != nil {
		return pn, fmt.Errorf("invalid uuid: %w", err)
	}
	pn.UUIDBytes = u

	pk, err := DecodeBase64Key(n.PublicKey)
	if err != nil {
		return pn, fmt.Errorf("invalid public_key: %w", err)
	}
	pn.PubKey = pk

	if n.ShortID != "" {
		s := strings.TrimSpace(n.ShortID)
		if len(s) > 16 || len(s)%2 != 0 {
			return pn, errors.New("short_id must be even hex chars, max 16")
		}
		b, err := hex.DecodeString(s)
		if err != nil {
			return pn, fmt.Errorf("invalid short_id: %w", err)
		}
		copy(pn.ShortID[:], b)
		pn.ShortIDLen = len(b)
	}

	if strings.TrimSpace(n.MLDSA65Verify) != "" {
		mb, err := DecodeBase64Any(n.MLDSA65Verify)
		if err != nil {
			return pn, fmt.Errorf("invalid mldsa65_verify: %w", err)
		}
		if _, err := mldsa.NewPublicKey(mldsa.MLDSA65(), mb); err != nil {
			return pn, fmt.Errorf("invalid mldsa65_verify public key: %w", err)
		}
		pn.MLDSA65Verify = mb
	}
	return pn, nil
}

// ParseVLESSURI parses standard vless://UUID@host:port?security=reality&sni=...&pbk=...&sid=...&pqv=...&flow=xtls-rprx-vision#Tag
func ParseVLESSURI(rawURI string) (ServerNode, error) {
	var node ServerNode
	u, err := url.Parse(strings.TrimSpace(rawURI))
	if err != nil {
		return node, err
	}
	if !strings.EqualFold(u.Scheme, "vless") {
		return node, fmt.Errorf("expected vless:// scheme, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return node, errors.New("missing server host in URI")
	}
	port := 443
	if p := u.Port(); p != "" {
		v, err := strconv.Atoi(p)
		if err != nil {
			return node, fmt.Errorf("invalid port %q", p)
		}
		port = v
	}
	uuid := u.User.Username()
	if uuid == "" {
		return node, errors.New("missing UUID in URI")
	}

	q := u.Query()
	pbk := q.Get("pbk")
	if pbk == "" {
		pbk = q.Get("password")
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = q.Get("peer")
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = "chrome"
	}
	name, _ := url.PathUnescape(u.Fragment)
	if name == "" {
		name = host
	}

	node = ServerNode{
		Name:          name,
		Server:        host,
		ServerPort:    port,
		UUID:          uuid,
		Flow:          q.Get("flow"),
		SNI:           sni,
		PublicKey:     pbk,
		ShortID:       q.Get("sid"),
		MLDSA65Verify: q.Get("pqv"),
		Fingerprint:   fp,
	}
	if _, err := ParseNode(node); err != nil {
		return node, err
	}
	return node, nil
}

func (n ParsedNode) Addr() string {
	return net.JoinHostPort(n.Raw.Server, strconv.Itoa(n.Raw.ServerPort))
}

func ParseUUID(s string) ([16]byte, error) {
	var out [16]byte
	cleaned := strings.ReplaceAll(strings.TrimSpace(s), "-", "")
	if len(cleaned) != 32 {
		return out, errors.New("UUID must be 32 hex chars")
	}
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

func DecodeBase64Key(s string) ([]byte, error) {
	b, err := DecodeBase64Any(s)
	if err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("expected 32-byte base64url/base64 key")
}

func DecodeBase64Any(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64url/base64 encoding")
}
