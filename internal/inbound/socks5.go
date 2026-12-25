package inbound

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

type UDPConn interface {
	WritePacket(payload []byte) error
	ReadPacket(dst []byte) (int, error)
	SetDeadline(t time.Time) error
	Close() error
}

type OutboundDialer interface {
	DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error)
	DialUDP(ctx context.Context, host string, port uint16) (UDPConn, error)
	GeneratePAC() string
}

// ServeSOCKS5 handles a single SOCKS5 connection (using br so peeked bytes are preserved).
func ServeSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader, dialer OutboundDialer) {
	defer conn.Close()

	// 1. Greeting: VER(1) + NMETHODS(1) + METHODS(N)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	// Reply NO AUTH (0x00)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request: VER(1) + CMD(1) + RSV(1) + ATYP(1)
	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd := req[1]
	host, port, err := readSOCKS5Addr(br, req[3])
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	switch cmd {
	case 0x01: // CONNECT
		remote, err := dialer.DialTCP(ctx, host, port)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer remote.Close()

		// Success reply
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		RelayBiDirectional(conn, br, remote)

	case 0x03: // UDP ASSOCIATE
		handleSOCKS5UDP(ctx, conn, dialer)

	default:
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func handleSOCKS5UDP(ctx context.Context, tcpConn net.Conn, dialer OutboundDialer) {
	localIP := "127.0.0.1"
	if ta, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil {
		localIP = ta.IP.String()
	}
	udpLn, err := net.ListenPacket("udp", net.JoinHostPort(localIP, "0"))
	if err != nil {
		_, _ = tcpConn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpLn.Close()

	ua := udpLn.LocalAddr().(*net.UDPAddr)
	reply := encodeSOCKS5Reply(ua.IP, uint16(ua.Port))
	if _, err := tcpConn.Write(reply); err != nil {
		return
	}

	// Close UDP listener when TCP control connection closes
	udpCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer cancel()
		_, _ = io.Copy(io.Discard, tcpConn)
		_ = udpLn.Close()
	}()

	type udpSession struct {
		remote   UDPConn
		lastSeen time.Time
	}
	var mu sync.Mutex
	sessions := make(map[string]*udpSession)
	defer func() {
		mu.Lock()
		for _, s := range sessions {
			_ = s.remote.Close()
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := udpLn.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 10 || buf[2] != 0x00 { // RSV(2) + FRAG(1) must be 0
			continue
		}
		dstHost, dstPort, hdrLen, err := parseSOCKS5AddrBytes(buf[3:n])
		if err != nil {
			continue
		}
		payload := buf[3+hdrLen : n]
		key := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))

		mu.Lock()
		sess, ok := sessions[key]
		if ok {
			sess.lastSeen = time.Now()
		}
		mu.Unlock()

		if !ok {
			remote, err := dialer.DialUDP(udpCtx, dstHost, dstPort)
			if err != nil {
				continue
			}
			sess = &udpSession{remote: remote, lastSeen: time.Now()}
			mu.Lock()
			sessions[key] = sess
			mu.Unlock()

			// Read responses from remote back to clientAddr
			go func(k string, r UDPConn, cAddr net.Addr, dHost string, dPort uint16) {
				defer func() {
					_ = r.Close()
					mu.Lock()
					delete(sessions, k)
					mu.Unlock()
				}()
				rbuf := make([]byte, 65535)
				for {
					_ = r.SetDeadline(time.Now().Add(60 * time.Second))
					rn, err := r.ReadPacket(rbuf)
					if err != nil {
						return
					}
					pkt := buildSOCKS5UDPPacket(dHost, dPort, rbuf[:rn])
					_, _ = udpLn.WriteTo(pkt, cAddr)
				}
			}(key, remote, clientAddr, dstHost, dstPort)
		}

		_ = sess.remote.WritePacket(payload)
	}
}

func readSOCKS5Addr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, fmt.Errorf("unsupported atyp 0x%02x", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p[:]), nil
}

func parseSOCKS5AddrBytes(b []byte) (string, uint16, int, error) {
	if len(b) < 4 {
		return "", 0, 0, errors.New("short address")
	}
	atyp := b[0]
	var host string
	var off int
	switch atyp {
	case 0x01:
		if len(b) < 7 {
			return "", 0, 0, errors.New("short ipv4")
		}
		host = net.IP(b[1:5]).String()
		off = 5
	case 0x03:
		l := int(b[1])
		if len(b) < 2+l+2 {
			return "", 0, 0, errors.New("short domain")
		}
		host = string(b[2 : 2+l])
		off = 2 + l
	case 0x04:
		if len(b) < 19 {
			return "", 0, 0, errors.New("short ipv6")
		}
		host = net.IP(b[1:17]).String()
		off = 17
	default:
		return "", 0, 0, errors.New("bad atyp")
	}
	port := binary.BigEndian.Uint16(b[off : off+2])
	return host, port, off + 2, nil
}

func encodeSOCKS5Reply(ip net.IP, port uint16) []byte {
	if ip4 := ip.To4(); ip4 != nil {
		out := make([]byte, 10)
		out[0], out[1], out[2], out[3] = 0x05, 0x00, 0x00, 0x01
		copy(out[4:8], ip4)
		binary.BigEndian.PutUint16(out[8:10], port)
		return out
	}
	ip6 := ip.To16()
	out := make([]byte, 22)
	out[0], out[1], out[2], out[3] = 0x05, 0x00, 0x00, 0x04
	copy(out[4:20], ip6)
	binary.BigEndian.PutUint16(out[20:22], port)
	return out
}

func buildSOCKS5UDPPacket(host string, port uint16, payload []byte) []byte {
	var out []byte
	out = append(out, 0x00, 0x00, 0x00)
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			out = append(out, 0x01)
			a4 := ip.As4()
			out = append(out, a4[:]...)
		} else {
			out = append(out, 0x04)
			a16 := ip.As16()
			out = append(out, a16[:]...)
		}
	} else {
		out = append(out, 0x03, byte(len(host)))
		out = append(out, host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	out = append(out, p[:]...)
	out = append(out, payload...)
	return out
}

// RelayBiDirectional copies bytes cleanly between a client conn (with buffered reader) and remote conn.
func RelayBiDirectional(client net.Conn, clientReader io.Reader, remote net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, clientReader)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, remote)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	wg.Wait()
}
