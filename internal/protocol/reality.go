package protocol

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"

	"vless-reality-client/internal/config"
)

// DialREALITY performs the client-side XTLS REALITY handshake over rawConn
// using uTLS (default HelloChrome_Auto, which includes X25519MLKEM768).
func DialREALITY(ctx context.Context, rawConn net.Conn, node config.ParsedNode) (*utls.UConn, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
		defer rawConn.SetDeadline(time.Time{})
	}

	var authKey []byte
	var verified bool
	var uConn *utls.UConn

	uCfg := &utls.Config{
		ServerName:                  node.Raw.SNI,
		InsecureSkipVerify:          true,
		SessionTicketsDisabled:      true,
		DynamicRecordSizingDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("REALITY: server sent no certificate")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("REALITY: parse server cert: %w", err)
			}
			if pub, ok := cert.PublicKey.(ed25519.PublicKey); ok {
				h := hmac.New(sha512.New, authKey)
				h.Write(pub)
				if bytes.Equal(h.Sum(nil), cert.Signature) {
					if len(node.MLDSA65Verify) > 0 {
						if len(cert.Extensions) > 0 && uConn != nil {
							h.Write(uConn.HandshakeState.Hello.Raw)
							h.Write(uConn.HandshakeState.ServerHello.Raw)
							verifyKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), node.MLDSA65Verify)
							if err == nil && mldsa.Verify(verifyKey, h.Sum(nil), cert.Extensions[0].Value, nil) == nil {
								verified = true
								return nil
							}
						}
						return errors.New("REALITY: ML-DSA-65 certificate verification failed")
					}
					verified = true
					return nil
				}
			}
			return errors.New("REALITY: server certificate HMAC mismatch (real site or MITM)")
		},
	}

	helloID := selectFingerprint(node.Raw.Fingerprint)
	uConn = utls.UClient(rawConn, uCfg, helloID)

	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("REALITY: build handshake state: %w", err)
	}

	hello := uConn.HandshakeState.Hello
	if len(hello.Raw) < 71 {
		return nil, errors.New("REALITY: ClientHello raw buffer too short")
	}

	// Zero out SessionId in hello.Raw first because hello.Raw is the AEAD AAD.
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId)

	// Populate 16-byte REALITY auth payload inside SessionId[:16]
	hello.SessionId[0] = 26 // client version 26.3.27
	hello.SessionId[1] = 3
	hello.SessionId[2] = 27
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:8], uint32(time.Now().Unix()))
	copy(hello.SessionId[8:16], node.ShortID[:])

	ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		return nil, errors.New("REALITY: uTLS fingerprint did not generate an X25519 ECDHE keyshare")
	}
	serverPub, err := ecdh.X25519().NewPublicKey(node.PubKey)
	if err != nil {
		return nil, fmt.Errorf("REALITY: invalid server public key: %w", err)
	}
	sharedSecret, err := ecdhe.ECDH(serverPub)
	if err != nil {
		return nil, fmt.Errorf("REALITY: X25519 ECDH failed: %w", err)
	}

	authKey = make([]byte, 32)
	if _, err := io.ReadFull(hkdf.New(sha256.New, sharedSecret, hello.Random[:20], []byte("REALITY")), authKey); err != nil {
		return nil, fmt.Errorf("REALITY: HKDF failed: %w", err)
	}

	var aead cipher.AEAD
	if aesgcmPreferred(hello.CipherSuites) {
		block, err := aes.NewCipher(authKey)
		if err != nil {
			return nil, err
		}
		aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
	} else {
		aead, err = chacha20poly1305.New(authKey)
		if err != nil {
			return nil, err
		}
	}

	aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("REALITY: TLS handshake failed: %w", err)
	}
	if !verified {
		return nil, errors.New("REALITY: handshake completed without temporary certificate verification")
	}
	return uConn, nil
}

func selectFingerprint(fp string) utls.ClientHelloID {
	switch strings.ToLower(strings.TrimSpace(fp)) {
	case "firefox":
		return utls.HelloFirefox_Auto
	case "safari":
		return utls.HelloSafari_Auto
	case "ios":
		return utls.HelloIOS_Auto
	case "edge":
		return utls.HelloEdge_Auto
	default:
		return utls.HelloChrome_Auto
	}
}

func aesgcmPreferred(ciphers []uint16) bool {
	for _, c := range ciphers {
		switch c {
		case utls.TLS_AES_128_GCM_SHA256,
			utls.TLS_AES_256_GCM_SHA384,
			utls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			utls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:
			return true
		case utls.TLS_CHACHA20_POLY1305_SHA256,
			utls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
			utls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305:
			return false
		}
	}
	return true
}
