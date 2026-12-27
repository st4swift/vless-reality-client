package tun

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"vless-reality-client/internal/router"
)

// FakeDNS allocates synthetic 198.18.x.x IPv4 addresses for proxied domains in TUN mode,
// while resolving DIRECT domains via the physical-interface-bound direct DNS server
// and remembering their real IPv4 addresses so TUN traffic routes them DIRECT cleanly.
type FakeDNS struct {
	mu           sync.RWMutex
	domainToIP   map[string]netip.Addr
	ipToDomain   map[netip.Addr]string
	nextOffset   uint32
	router       *router.Router
	directDNS    string
	directDialer *net.Dialer
}

func NewFakeDNS(r *router.Router, directDNS string, directDialer *net.Dialer) *FakeDNS {
	if directDNS == "" {
		directDNS = "223.5.5.5:53"
	}
	return &FakeDNS{
		domainToIP:   make(map[string]netip.Addr),
		ipToDomain:   make(map[netip.Addr]string),
		nextOffset:   10, // start from 198.18.0.10
		router:       r,
		directDNS:    directDNS,
		directDialer: directDialer,
	}
}

func (f *FakeDNS) SetDirectDialer(d *net.Dialer) {
	f.mu.Lock()
	f.directDialer = d
	f.mu.Unlock()
}

func (f *FakeDNS) IsFakeIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.Is4() {
		return false
	}
	a := ip.As4()
	return a[0] == 198 && (a[1] == 18 || a[1] == 19)
}

func (f *FakeDNS) LookupDomain(ip netip.Addr) (string, bool) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	d, ok := f.ipToDomain[ip.Unmap()]
	return d, ok
}

func (f *FakeDNS) recordDirectIPs(domain string, resp []byte) {
	ips := extractDNSIPv4Answers(resp)
	if len(ips) == 0 {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ip := range ips {
		if !f.IsFakeIP(ip) {
			f.ipToDomain[ip] = domain
		}
	}
}

func (f *FakeDNS) allocFakeIP(domain string) netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ip, ok := f.domainToIP[domain]; ok {
		return ip
	}
	offset := f.nextOffset
	f.nextOffset++
	if f.nextOffset >= 65000 {
		f.nextOffset = 10
	}
	ip := netip.AddrFrom4([4]byte{198, 18, byte(offset >> 8), byte(offset & 0xff)})
	if oldDom, exists := f.ipToDomain[ip]; exists {
		delete(f.domainToIP, oldDom)
	}
	f.domainToIP[domain] = ip
	f.ipToDomain[ip] = domain
	return ip
}

// HandleDNSQuery processes a raw DNS UDP payload and returns a DNS response payload.
func (f *FakeDNS) HandleDNSQuery(ctx context.Context, query []byte) []byte {
	domain, qtype, ok := parseDNSQuestion(query)
	if !ok {
		return f.forwardDirectDNS(ctx, query)
	}

	act := f.router.Match(domain)
	if act == router.ActionDirect {
		resp := f.forwardDirectDNS(ctx, query)
		if qtype == 1 && len(resp) > 12 {
			f.recordDirectIPs(domain, resp)
		}
		return resp
	}
	if act == router.ActionReject {
		return buildDNSNXDomain(query)
	}

	// For PROXY domains:
	// - A (1): return synthetic 198.18.x.x Fake-IP so traffic enters utun cleanly.
	// - AAAA (28), SVCB (64), HTTPS (65): return empty NOERROR to prevent IPv6 leaks,
	//   poisoned ipv4hint/ipv6hint from domestic DNS, and forced QUIC/HTTP3 upgrades.
	switch qtype {
	case 1: // A
		fakeIP := f.allocFakeIP(domain)
		return buildDNSAResponse(query, fakeIP.As4())
	case 28, 64, 65: // AAAA, SVCB, HTTPS
		return buildDNSEmptyResponse(query)
	default:
		return buildDNSEmptyResponse(query)
	}
}

func (f *FakeDNS) forwardDirectDNS(ctx context.Context, query []byte) []byte {
	f.mu.RLock()
	dialer := f.directDialer
	f.mu.RUnlock()
	c, err := dialer.DialContext(ctx, "udp", f.directDNS)
	if err != nil {
		return buildDNSEmptyResponse(query)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(query); err != nil {
		return buildDNSEmptyResponse(query)
	}
	resp := make([]byte, 4096)
	n, err := c.Read(resp)
	if err != nil {
		return buildDNSEmptyResponse(query)
	}
	return resp[:n]
}

func parseDNSQuestion(msg []byte) (domain string, qtype uint16, ok bool) {
	if len(msg) < 17 {
		return "", 0, false
	}
	qdCount := binary.BigEndian.Uint16(msg[4:6])
	if qdCount == 0 {
		return "", 0, false
	}
	pos := 12
	var labels []string
	for pos < len(msg) {
		l := int(msg[pos])
		pos++
		if l == 0 {
			break
		}
		if l&0xc0 != 0 || pos+l > len(msg) {
			return "", 0, false
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(msg) || len(labels) == 0 {
		return "", 0, false
	}
	qtype = binary.BigEndian.Uint16(msg[pos : pos+2])
	return strings.ToLower(strings.Join(labels, ".")), qtype, true
}

// extractDNSIPv4Answers extracts all IPv4 A record addresses from a DNS response packet.
func extractDNSIPv4Answers(msg []byte) []netip.Addr {
	if len(msg) < 12 {
		return nil
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if anCount == 0 {
		return nil
	}
	pos := 12
	for i := 0; i < qdCount; i++ {
		next, ok := skipDNSName(msg, pos)
		if !ok || next+4 > len(msg) {
			return nil
		}
		pos = next + 4
	}
	var out []netip.Addr
	for i := 0; i < anCount; i++ {
		next, ok := skipDNSName(msg, pos)
		if !ok || next+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[next : next+2])
		rdlen := int(binary.BigEndian.Uint16(msg[next+8 : next+10]))
		rdataStart := next + 10
		if rdataStart+rdlen > len(msg) {
			break
		}
		if rtype == 1 && rdlen == 4 {
			var b [4]byte
			copy(b[:], msg[rdataStart:rdataStart+4])
			out = append(out, netip.AddrFrom4(b))
		}
		pos = rdataStart + rdlen
	}
	return out
}

func skipDNSName(msg []byte, pos int) (int, bool) {
	for pos < len(msg) {
		l := int(msg[pos])
		if l == 0 {
			return pos + 1, true
		}
		if l&0xc0 == 0xc0 {
			if pos+2 > len(msg) {
				return 0, false
			}
			return pos + 2, true
		}
		pos += 1 + l
	}
	return 0, false
}

func buildDNSAResponse(query []byte, ip4 [4]byte) []byte {
	// Find end of question section
	qEnd := 12
	for qEnd < len(query) && query[qEnd] != 0 {
		qEnd += int(query[qEnd]) + 1
	}
	qEnd += 5 // null terminator + QTYPE(2) + QCLASS(2)
	if qEnd > len(query) {
		return buildDNSEmptyResponse(query)
	}

	resp := make([]byte, qEnd+16)
	copy(resp[:qEnd], query[:qEnd])
	resp[2] = 0x81 // QR=1, RD=1
	resp[3] = 0x80 // RA=1, RCODE=0
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 1)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	ans := resp[qEnd:]
	ans[0], ans[1] = 0xc0, 0x0c // pointer to question name at offset 12
	binary.BigEndian.PutUint16(ans[2:4], 1)
	binary.BigEndian.PutUint16(ans[4:6], 1)
	binary.BigEndian.PutUint32(ans[6:10], 1) // TTL = 1s so stale fake IPs don't linger
	binary.BigEndian.PutUint16(ans[10:12], 4)
	copy(ans[12:16], ip4[:])
	return resp
}

func buildDNSEmptyResponse(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	// Trim any EDNS0/additional sections cleanly by keeping only header + question
	qEnd, ok := skipDNSName(query, 12)
	if !ok || qEnd+4 > len(query) {
		resp := append([]byte(nil), query...)
		resp[2] = 0x81
		resp[3] = 0x80
		binary.BigEndian.PutUint16(resp[6:8], 0)
		binary.BigEndian.PutUint16(resp[8:10], 0)
		binary.BigEndian.PutUint16(resp[10:12], 0)
		return resp
	}
	qEnd += 4
	resp := make([]byte, qEnd)
	copy(resp, query[:qEnd])
	resp[2] = 0x81
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], 0)
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)
	return resp
}

func buildDNSNXDomain(query []byte) []byte {
	if len(query) < 12 {
		return nil
	}
	resp := buildDNSEmptyResponse(query)
	if len(resp) >= 4 {
		resp[3] = 0x83 // RCODE=3 (NXDOMAIN)
	}
	return resp
}
