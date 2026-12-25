package inbound

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// ServeMixed auto-detects SOCKS5, HTTP proxy, HTTPS CONNECT, and /proxy.pac on a single port.
func ServeMixed(ctx context.Context, conn net.Conn, dialer OutboundDialer) {
	br := bufio.NewReaderSize(conn, 16*1024)
	first, err := br.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}

	if first[0] == 0x05 {
		ServeSOCKS5(ctx, conn, br, dialer)
		return
	}
	serveHTTPProxy(ctx, conn, br, dialer)
}

func serveHTTPProxy(ctx context.Context, conn net.Conn, br *bufio.Reader, dialer OutboundDialer) {
	defer conn.Close()

	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}

		// Serve dynamic /proxy.pac directly
		if req.Method == http.MethodGet && (req.URL.Path == "/proxy.pac" || req.RequestURI == "/proxy.pac") {
			pac := dialer.GeneratePAC()
			resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(pac), pac)
			_, _ = io.WriteString(conn, resp)
			return
		}

		if req.Method == http.MethodConnect {
			host, port := splitHostPortDefault(req.Host, 443)
			remote, err := dialer.DialTCP(ctx, host, port)
			if err != nil {
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
				return
			}
			defer remote.Close()
			if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
				return
			}
			RelayBiDirectional(conn, br, remote)
			return
		}

		// Plain HTTP proxy request
		targetHost := req.URL.Host
		if targetHost == "" {
			targetHost = req.Host
		}
		host, port := splitHostPortDefault(targetHost, 80)
		remote, err := dialer.DialTCP(ctx, host, port)
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}

		req.RequestURI = ""
		req.Header.Del("Proxy-Connection")
		req.Header.Del("Proxy-Authorization")
		if err := req.Write(remote); err != nil {
			_ = remote.Close()
			return
		}

		resp, err := http.ReadResponse(bufio.NewReader(remote), req)
		if err != nil {
			_ = remote.Close()
			return
		}
		err = resp.Write(conn)
		_ = resp.Body.Close()
		_ = remote.Close()
		if err != nil || req.Close || resp.Close {
			return
		}
	}
}

func splitHostPortDefault(hostport string, defaultPort uint16) (string, uint16) {
	hostport = strings.TrimSpace(hostport)
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		return strings.Trim(hostport, "[]"), defaultPort
	}
	v, err := strconv.Atoi(p)
	if err != nil || v <= 0 || v > 65535 {
		return h, defaultPort
	}
	return h, uint16(v)
}
