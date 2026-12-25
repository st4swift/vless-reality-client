package protocol

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"reflect"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	utls "github.com/refraction-networking/utls"
)

const (
	visionCmdContinue byte = 0x00
	visionCmdEnd      byte = 0x01
	visionCmdDirect   byte = 0x02

	visionMaxBlockContent = 8192
)

var (
	tlsClientHelloPrefix = []byte{0x16, 0x03, 0x01}
	tlsServerHelloPrefix = []byte{0x16, 0x03, 0x03}
	tlsAppDataPrefix     = []byte{0x17, 0x03, 0x03}
	tls13SupportedVerExt = []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04}
)

// VisionConn wraps a REALITY uTLS connection and its underlying raw TCP connection,
// implementing client-side VLESS v0 + xtls-rprx-vision framing, padding, and direct copy.
type VisionConn struct {
	uConn   *utls.UConn
	rawConn net.Conn
	uuid    [16]byte
	reqHdr  []byte // VLESS v0 request header prepended to first write

	// Shared TLS sniffing state
	stateMu              sync.Mutex
	packetsToFilter      int
	isTLS                bool
	isTLS12OrAbove       bool
	enableXTLS           bool
	remainingServerHello int

	// Write path state
	writeMu       sync.Mutex
	writeFirst    bool
	writePadding  bool
	writeDirect   bool
	directSwitched atomic.Bool

	// Read path state
	readMu            sync.Mutex
	readRespHdrDone   bool
	readFirstBlock    bool
	readPadding       bool
	readDirect        bool
	readLeftover      []byte
	readBlockRem      int
	readPadRem        int
	readCurrentCmd    byte
	readBlockHdrReady bool
}

func NewVisionConn(uConn *utls.UConn, rawConn net.Conn, uuid [16]byte, vlessReqHeader []byte) *VisionConn {
	return &VisionConn{
		uConn:           uConn,
		rawConn:         rawConn,
		uuid:            uuid,
		reqHdr:          vlessReqHeader,
		packetsToFilter: 8,
		writeFirst:      true,
		writePadding:    true,
		readFirstBlock:  true,
		readPadding:     true,
	}
}

func (c *VisionConn) filterTLS(data []byte) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()

	if c.packetsToFilter <= 0 || len(data) == 0 {
		return
	}
	c.packetsToFilter--

	if len(data) >= 6 {
		switch {
		case bytes.Equal(data[:3], tlsClientHelloPrefix):
			c.isTLS = true
		case bytes.Equal(data[:3], tlsServerHelloPrefix):
			c.isTLS = true
			c.isTLS12OrAbove = true
			recordLen := int(binary.BigEndian.Uint16(data[3:5]))
			c.remainingServerHello = recordLen + 5
		}
	}

	if c.remainingServerHello > 0 {
		scanLen := len(data)
		if scanLen > c.remainingServerHello {
			scanLen = c.remainingServerHello
		}
		if bytes.Contains(data[:scanLen], tls13SupportedVerExt) {
			c.enableXTLS = true
		}
		c.remainingServerHello -= scanLen
	}
}

func (c *VisionConn) snapshot() (packetsLeft int, isTLS, isTLS12OrAbove, enableXTLS bool) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.packetsToFilter, c.isTLS, c.isTLS12OrAbove, c.enableXTLS
}

func (c *VisionConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.writeDirect {
		return c.rawConn.Write(p)
	}
	if !c.writePadding {
		return c.uConn.Write(p)
	}

	c.filterTLS(p)
	packetsLeft, isTLS, isTLS12OrAbove, enableXTLS := c.snapshot()
	isInnerAppData := len(p) >= 5 && bytes.Equal(p[:3], tlsAppDataPrefix)

	cmd := visionCmdContinue
	switchToDirect := false
	if isInnerAppData && enableXTLS {
		cmd = visionCmdDirect
		switchToDirect = true
		c.writePadding = false
	} else if (isInnerAppData && isTLS12OrAbove && !enableXTLS) || (packetsLeft <= 0 && !isTLS) {
		cmd = visionCmdEnd
		c.writePadding = false
	}

	var out bytes.Buffer
	if c.writeFirst {
		out.Write(c.reqHdr)
		c.reqHdr = nil
	}

	firstBlock := c.writeFirst
	c.writeFirst = false

	rem := p
	if len(rem) == 0 && firstBlock {
		// Edge case: zero-length write on first packet
		out.Write(c.uuid[:])
		var hdr [5]byte
		hdr[0] = cmd
		out.Write(hdr[:])
	}
	for len(rem) > 0 {
		blockLen := len(rem)
		blkCmd := cmd
		if blockLen > visionMaxBlockContent {
			blockLen = visionMaxBlockContent
			blkCmd = visionCmdContinue
		}
		block := rem[:blockLen]
		rem = rem[blockLen:]

		padLen := calcPaddingLen(blockLen, isTLS)
		if firstBlock {
			out.Write(c.uuid[:])
			firstBlock = false
		}
		var hdr [5]byte
		hdr[0] = blkCmd
		binary.BigEndian.PutUint16(hdr[1:3], uint16(blockLen))
		binary.BigEndian.PutUint16(hdr[3:5], uint16(padLen))
		out.Write(hdr[:])
		out.Write(block)
		if padLen > 0 {
			pad := make([]byte, padLen)
			_, _ = rand.Read(pad)
			out.Write(pad)
		}
	}

	if _, err := c.uConn.Write(out.Bytes()); err != nil {
		return 0, err
	}
	if switchToDirect {
		c.writeDirect = true
		c.directSwitched.Store(true)
	}
	return len(p), nil
}

func (c *VisionConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if len(c.readLeftover) > 0 {
		n := copy(p, c.readLeftover)
		c.readLeftover = c.readLeftover[n:]
		return n, nil
	}

	if c.readDirect {
		return c.rawConn.Read(p)
	}
	if !c.readPadding {
		return c.uConn.Read(p)
	}

	// Read VLESS v0 response header once before first Vision block
	if !c.readRespHdrDone {
		var respHdr [2]byte
		if _, err := io.ReadFull(c.uConn, respHdr[:]); err != nil {
			return 0, err
		}
		if respHdr[0] != 0x00 {
			return 0, errors.New("VLESS: invalid response version")
		}
		if respHdr[1] > 0 {
			if _, err := io.CopyN(io.Discard, c.uConn, int64(respHdr[1])); err != nil {
				return 0, err
			}
		}
		c.readRespHdrDone = true
	}

	for {
		// If we are still draining content bytes of the current Vision block
		if c.readBlockRem > 0 {
			toRead := len(p)
			if toRead > c.readBlockRem {
				toRead = c.readBlockRem
			}
			n, err := c.uConn.Read(p[:toRead])
			if n > 0 {
				c.readBlockRem -= n
				c.filterTLS(p[:n])
				if c.readBlockRem == 0 {
					if ferr := c.finishCurrentBlock(); ferr != nil {
						return n, ferr
					}
				}
				return n, nil
			}
			return 0, err
		}

		// Read leading 16-byte UUID on very first Vision block
		if c.readFirstBlock {
			var u [16]byte
			if _, err := io.ReadFull(c.uConn, u[:]); err != nil {
				return 0, err
			}
			c.readFirstBlock = false
			if u != c.uuid {
				// Server did not send Vision framing; fall back to plain stream
				c.readPadding = false
				n := copy(p, u[:])
				if n < len(u) {
					c.readLeftover = append([]byte(nil), u[n:]...)
				}
				return n, nil
			}
		}

		// Read 5-byte Vision block header
		var hdr [5]byte
		if _, err := io.ReadFull(c.uConn, hdr[:]); err != nil {
			return 0, err
		}
		c.readCurrentCmd = hdr[0]
		c.readBlockRem = int(binary.BigEndian.Uint16(hdr[1:3]))
		c.readPadRem = int(binary.BigEndian.Uint16(hdr[3:5]))

		if c.readBlockRem == 0 {
			if err := c.finishCurrentBlock(); err != nil {
				return 0, err
			}
			if len(c.readLeftover) > 0 {
				n := copy(p, c.readLeftover)
				c.readLeftover = c.readLeftover[n:]
				return n, nil
			}
			if c.readDirect {
				return c.rawConn.Read(p)
			}
			if !c.readPadding {
				return c.uConn.Read(p)
			}
			continue
		}
	}
}

func (c *VisionConn) finishCurrentBlock() error {
	if c.readPadRem > 0 {
		if _, err := io.CopyN(io.Discard, c.uConn, int64(c.readPadRem)); err != nil {
			return err
		}
		c.readPadRem = 0
	}

	switch c.readCurrentCmd {
	case visionCmdContinue:
		return nil
	case visionCmdEnd:
		c.readPadding = false
		return nil
	case visionCmdDirect:
		c.readPadding = false
		c.readDirect = true
		c.directSwitched.Store(true)
		decrypted, raw := drainUTLSReadBuffers(c.uConn)
		if len(decrypted) > 0 {
			c.readLeftover = append(c.readLeftover, decrypted...)
		}
		if len(raw) > 0 {
			c.readLeftover = append(c.readLeftover, raw...)
		}
		return nil
	default:
		return errors.New("Vision: unknown padding command")
	}
}

func (c *VisionConn) Close() error {
	// Never call uConn.Close() after switching to direct mode, so no outer TLS
	// close_notify alert leaks into the raw inner TLS stream.
	if c.directSwitched.Load() {
		return c.rawConn.Close()
	}
	return c.rawConn.Close()
}

func (c *VisionConn) CloseWrite() error {
	if cw, ok := c.rawConn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *VisionConn) LocalAddr() net.Addr                { return c.rawConn.LocalAddr() }
func (c *VisionConn) RemoteAddr() net.Addr               { return c.rawConn.RemoteAddr() }
func (c *VisionConn) SetDeadline(t time.Time) error      { return c.rawConn.SetDeadline(t) }
func (c *VisionConn) SetReadDeadline(t time.Time) error  { return c.rawConn.SetReadDeadline(t) }
func (c *VisionConn) SetWriteDeadline(t time.Time) error { return c.rawConn.SetWriteDeadline(t) }

func calcPaddingLen(contentLen int, longPadding bool) int {
	if longPadding && contentLen < 900 {
		return randIntn(500) + 900 - contentLen
	}
	return randIntn(256)
}

func randIntn(max int) int {
	if max <= 1 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return int(n.Int64())
}

// drainUTLSReadBuffers extracts unread decrypted (input) and raw ciphertext (rawInput)
// bytes from utls.UConn's embedded Conn before switching reads to rawConn.
func drainUTLSReadBuffers(uc *utls.UConn) (decrypted []byte, raw []byte) {
	if uc == nil || uc.Conn == nil {
		return nil, nil
	}
	elem := reflect.ValueOf(uc.Conn).Elem()

	if f := elem.FieldByName("input"); f.IsValid() && f.CanAddr() {
		if r := extractReader(f); r != nil && r.Len() > 0 {
			decrypted, _ = io.ReadAll(r)
		}
	}
	if f := elem.FieldByName("rawInput"); f.IsValid() && f.CanAddr() {
		if b := extractBuffer(f); b != nil && b.Len() > 0 {
			raw = append([]byte(nil), b.Bytes()...)
			b.Reset()
		}
	}
	return decrypted, raw
}

func extractReader(f reflect.Value) *bytes.Reader {
	ptr := unsafe.Pointer(f.UnsafeAddr())
	switch f.Kind() {
	case reflect.Struct:
		return (*bytes.Reader)(ptr)
	case reflect.Ptr:
		return *(**bytes.Reader)(ptr)
	default:
		return nil
	}
}

func extractBuffer(f reflect.Value) *bytes.Buffer {
	ptr := unsafe.Pointer(f.UnsafeAddr())
	switch f.Kind() {
	case reflect.Struct:
		return (*bytes.Buffer)(ptr)
	case reflect.Ptr:
		return *(**bytes.Buffer)(ptr)
	default:
		return nil
	}
}
