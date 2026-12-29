// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package quicwire

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

// listenLoopback starts a QUIC listener on loopback and returns it with the
// roots that verify its certificate.
func listenLoopback(t *testing.T) (*quicgo.Listener, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "platform.test"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)

	listener, err := quicgo.ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		NextProtos:   []string{ALPNProtocol},
		MinVersion:   tls.VersionTLS13,
	}, nil)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	return listener, roots
}

// TestClientCancelsReadSideWhenDone: the client gives up the receive side of
// a request's stream however the exchange ends, so the connection does not
// keep the stream's state. The server never closes its send side here: only
// the client's cancellation can end it.
func TestClientCancelsReadSideWhenDone(t *testing.T) {
	tests := []struct {
		name    string
		payload []byte
		serve   func(stream *quicgo.Stream) error
		wantErr bool
	}{
		{
			// The payload exceeds the stream's flow-control window, so the
			// client is still writing it when the server refuses the stream.
			name:    "refused while the request body is being written",
			payload: make([]byte, MaxPayloadSize),
			serve: func(stream *quicgo.Stream) error {
				if _, err := io.ReadFull(stream, make([]byte, 1)); err != nil {
					return err
				}
				stream.CancelRead(0)
				return nil
			},
			wantErr: true,
		},
		{
			name: "response over the size limit",
			serve: func(stream *quicgo.Stream) error {
				if _, err := ReadRequest(stream); err != nil {
					return err
				}
				_, err := stream.Write(binary.BigEndian.AppendUint32([]byte{StatusOK}, MaxPayloadSize+1))
				return err
			},
			wantErr: true,
		},
		{
			name: "response read",
			serve: func(stream *quicgo.Stream) error {
				if _, err := ReadRequest(stream); err != nil {
					return err
				}
				return WriteResponse(stream, &Response{Status: StatusOK, Payload: []byte("pong")})
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			listener, roots := listenLoopback(t)
			served := make(chan error, 1)
			go func() {
				served <- func() error {
					conn, err := listener.Accept(ctx)
					if err != nil {
						return err
					}
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return err
					}
					if err := tt.serve(stream); err != nil {
						return err
					}
					select {
					case <-stream.Context().Done():
						return context.Cause(stream.Context())
					case <-ctx.Done():
						return errors.New("the client kept its read side open")
					}
				}()
			}()

			client, err := NewClient(&ClientConfig{
				ServerAddr: listener.Addr().String(),
				Timeout:    5 * time.Second,
				RootCAs:    roots,
				NextProtos: []string{ALPNProtocol},
			})
			if err != nil {
				t.Fatalf("new client: %v", err)
			}
			defer client.Close()

			_, err = client.SendRequest(ctx, OpHealth, tt.payload)
			if (err != nil) != tt.wantErr {
				t.Fatalf("SendRequest error = %v, want error %t", err, tt.wantErr)
			}

			// The connection stays open: the stream alone must have ended.
			err = <-served
			var streamErr *quicgo.StreamError
			if !errors.As(err, &streamErr) || !streamErr.Remote {
				t.Fatalf("server's send side ended with %v, want the client's cancellation", err)
			}
		})
	}
}
