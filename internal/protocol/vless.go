package protocol

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"time"

	"vless-reality-client/internal/config"
)

const (
	vlessVersion0 = 0x00

	vlessCmdTCP = 0x01
	vlessCmdUDP = 0x02

	vlessAtypIPv4   = 0x01
	vlessAtypDomain = 0x02
	vlessAtypIPv6   = 0x03
)

type DialControl func(network, address string, c syscall.RawConn) error

// DialVLESS establishes a VLESS + REALITY (+ Vision for TCP) tunnel to targetHost:targetPort.
func DialVLESS(ctx context.Context, node config.ParsedNode, targetHost string, targetPort uint16, isUDP bool, ctrl DialControl) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   ctrl,
	}

	rawConn, err := dialer.DialContext(ctx, "tcp", node.Addr())
	if err != nil {
		return nil, fmt.Errorf("dial server %s: %w", node.Addr(), err)
	}
	if tc, ok := rawConn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}

	uConn, err := DialREALITY(ctx, rawConn, node)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	cmd := byte(vlessCmdTCP)
	flow := node.Raw.Flow
	if isUDP {
		cmd = vlessCmdUDP
		flow = "" // Vision only applies to TCP
	}

	reqHdr, err := encodeVLESSRequestHeader(node.UUIDBytes, flow, cmd, targetHost, targetPort)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}

	if !isUDP && flow == "xtls-rprx-vision" {
		return NewVisionConn(uConn, rawConn, node.UUIDBytes, reqHdr), nil
	}

	// Plain VLESS over REALITY (TCP without Vision or UDP-over-VLESS)
	if _, err := uConn.Write(reqHdr); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("write VLESS header: %w", err)
	}
	return &plainVLESSConn{
		Conn:    uConn,
		rawConn: rawConn,
	}, nil
}

// plainVLESSConn strips the 2-byte VLESS response header on first Read.
type plainVLESSConn struct {
	net.Conn
	rawConn  net.Conn
	respOnce sync.Once
	respErr  error
}

func (c *plainVLESSConn) Read(p []byte) (int, error) {
	c.respOnce.Do(func() {
		var hdr [2]byte
		if _, err := io.ReadFull(c.Conn, hdr[:]); err != nil {
			c.respErr = err
			return
		}
		if hdr[0] != 0x00 {
			c.respErr = errors.New("VLESS: invalid response version")
			return
		}
		if hdr[1] > 0 {
			_, c.respErr = io.CopyN(io.Discard, c.Conn, int64(hdr[1]))
		}
	})
	if c.respErr != nil {
		return 0, c.respErr
	}
	return c.Conn.Read(p)
}

func (c *plainVLESSConn) Close() error {
	return c.rawConn.Close()
}

// VLESSUDPConn frames/unframes [2-byte BE length][payload] over a VLESS UDP stream.
type VLESSUDPConn struct {
	conn net.Conn
	wMu  sync.Mutex
	rMu  sync.Mutex
}

func DialVLESSUDP(ctx context.Context, node config.ParsedNode, targetHost string, targetPort uint16, ctrl DialControl) (*VLESSUDPConn, error) {
	c, err := DialVLESS(ctx, node, targetHost, targetPort, true, ctrl)
	if err != nil {
		return nil, err
	}
	return &VLESSUDPConn{conn: c}, nil
}

func (u *VLESSUDPConn) WritePacket(payload []byte) error {
	if len(payload) > 65535 {
		return errors.New("UDP payload exceeds 65535 bytes")
	}
	u.wMu.Lock()
	defer u.wMu.Unlock()
	buf := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(buf[:2], uint16(len(payload)))
	copy(buf[2:], payload)
	_, err := u.conn.Write(buf)
	return err
}

func (u *VLESSUDPConn) ReadPacket(dst []byte) (int, error) {
	u.rMu.Lock()
	defer u.rMu.Unlock()
	var lenBuf [2]byte
	if _, err := io.ReadFull(u.conn, lenBuf[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(lenBuf[:]))
	if n > len(dst) {
		tmp := make([]byte, n)
		if _, err := io.ReadFull(u.conn, tmp); err != nil {
			return 0, err
		}
		return copy(dst, tmp), nil
	}
	if _, err := io.ReadFull(u.conn, dst[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func (u *VLESSUDPConn) SetDeadline(t time.Time) error { return u.conn.SetDeadline(t) }
func (u *VLESSUDPConn) Close() error                  { return u.conn.Close() }

func encodeVLESSRequestHeader(uuid [16]byte, flow string, cmd byte, host string, port uint16) ([]byte, error) {
	var addons []byte
	if flow != "" {
		// Protobuf field 1 (string Flow): tag 0x0a + varint len + bytes
		var b bytes.Buffer
		b.WriteByte(0x0a)
		var lenBuf [binary.MaxVarintLen64]byte
		n := binary.PutUvarint(lenBuf[:], uint64(len(flow)))
		b.Write(lenBuf[:n])
		b.WriteString(flow)
		addons = b.Bytes()
	}
	if len(addons) > 255 {
		return nil, errors.New("VLESS addons too large")
	}

	var out bytes.Buffer
	out.WriteByte(vlessVersion0)
	out.Write(uuid[:])
	out.WriteByte(byte(len(addons)))
	out.Write(addons)
	out.WriteByte(cmd)
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], port)
	out.Write(portBuf[:])

	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			out.WriteByte(vlessAtypIPv4)
			a4 := ip.As4()
			out.Write(a4[:])
		} else {
			out.WriteByte(vlessAtypIPv6)
			a16 := ip.As16()
			out.Write(a16[:])
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid target domain %q", host)
		}
		out.WriteByte(vlessAtypDomain)
		out.WriteByte(byte(len(host)))
		out.WriteString(host)
	}
	return out.Bytes(), nil
}
