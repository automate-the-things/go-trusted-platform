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

package quicagent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"strconv"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/deployer"
)

// The QUIC deploy agent is the deployer's TransportQUIC: a program that
// imports this package can deploy to a target that runs only the agent.
func init() {
	deployer.RegisterTransport(deployer.TransportQUIC, NewRemoteHost)
}

// NewRemoteHost is the deployer.TransportQUIC factory: a Client for the
// agent at config.Host:config.AgentPort, presenting the certificate at
// config.AgentCertPath and verifying the agent against config.AgentCAPath
// under config.AgentServerName (empty means config.Host).
func NewRemoteHost(config *deployer.DeployConfig) (deployer.RemoteHost, error) {
	if config.Host == "" {
		return nil, deployer.ErrInvalidDeployConfig{Field: "host", Reason: "must not be empty"}
	}
	port := config.AgentPort
	if port == 0 {
		port = deployer.DefaultAgentPort
	}
	serverName := config.AgentServerName
	if serverName == "" {
		serverName = config.Host
	}
	tlsConf, err := ClientTLSConfig(config.AgentCertPath, config.AgentKeyPath, config.AgentCAPath, serverName)
	if err != nil {
		return nil, err
	}
	return NewClient(net.JoinHostPort(config.Host, strconv.Itoa(port)), tlsConf)
}

// ClientTLSConfig loads the deployer's side of the mutual TLS: the PEM
// client certificate and key, and the PEM CA bundle the agent's
// certificate must chain to.
func ClientTLSConfig(certPath, keyPath, caPath, serverName string) (*tls.Config, error) {
	cert, err := loadKeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	pool, err := loadCAPool(caPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// ServerTLSConfig loads the agent's side of the mutual TLS: the PEM agent
// certificate and key, and the PEM CA bundle a deployer's client
// certificate must chain to.
func ServerTLSConfig(certPath, keyPath, clientCAPath string) (*tls.Config, error) {
	cert, err := loadKeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	pool, err := loadCAPool(clientCAPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

// ListenAndServe runs the agent on the UDP address addr until ctx is
// done; it is the agent's whole lifecycle (cmd/deploy-agent). ready, when
// not nil, receives the bound address once the agent listens. deployers
// are the names the agent serves (see NewServer).
func ListenAndServe(ctx context.Context, addr string, tlsConf *tls.Config, deployers []string, logger *slog.Logger, ready func(net.Addr)) error {
	srv, err := NewServer(tlsConf, deployers, logger)
	if err != nil {
		return err
	}
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	defer pc.Close()
	if ready != nil {
		ready(pc.LocalAddr())
	}
	if logger != nil {
		logger.Info("deploy agent listening", slog.String("addr", pc.LocalAddr().String()))
	}
	return srv.Serve(ctx, pc)
}

// WriteCSR writes a PEM PKCS#10 certificate request to csrPath for the key
// at keyPath, naming names as DNS SANs (the first is also the subject CN).
// When keyPath does not exist it is created first with a fresh ECDSA P-256
// key, mode 0600; an existing key is kept and used, never overwritten, so a
// renewal request carries the key the host already holds. The agent sends
// the request for its own certificate (names: the host name the deployer
// dials) and a deployer for its client certificate (names: the deployer
// name the agent is started with -deployer).
func WriteCSR(keyPath, csrPath string, names []string) error {
	if len(names) == 0 {
		return ErrInvalidTLSConfig{Reason: "a certificate request needs at least one DNS name"}
	}
	if keyPath == "" || csrPath == "" {
		return ErrInvalidTLSConfig{Reason: "a certificate request needs a key path and an output path"}
	}
	key, err := loadOrCreateKey(keyPath)
	if err != nil {
		return err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:            pkix.Name{CommonName: names[0]},
		DNSNames:           names,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
	}, key)
	if err != nil {
		return err
	}
	return os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o644)
}

// loadOrCreateKey returns the ECDSA key at path, creating a P-256 key there
// (mode 0600, exclusive create) when the file does not exist.
func loadOrCreateKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, ErrLoadTLS{What: "key", Path: path, Cause: errors.New("no PEM block")}
		}
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, ErrLoadTLS{What: "key", Path: path, Cause: err}
		}
		key, ok := parsed.(*ecdsa.PrivateKey)
		if !ok {
			return nil, ErrLoadTLS{What: "key", Path: path, Cause: fmt.Errorf("%T is not an ECDSA key", parsed)}
		}
		return key, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, ErrLoadTLS{What: "key", Path: path, Cause: err}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, ErrLoadTLS{What: "key", Path: path, Cause: err}
	}
	if err := pem.Encode(f, &pem.Block{Type: "EC PRIVATE KEY", Bytes: der}); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, ErrLoadTLS{What: "key", Path: path, Cause: err}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, ErrLoadTLS{What: "key", Path: path, Cause: err}
	}
	return key, nil
}

func loadKeyPair(certPath, keyPath string) (tls.Certificate, error) {
	if certPath == "" {
		return tls.Certificate{}, ErrLoadTLS{What: "certificate", Path: certPath, Cause: errors.New("no path")}
	}
	if keyPath == "" {
		return tls.Certificate{}, ErrLoadTLS{What: "key", Path: keyPath, Cause: errors.New("no path")}
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, ErrLoadTLS{What: "certificate and key", Path: certPath, Cause: err}
	}
	return cert, nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	if path == "" {
		return nil, ErrLoadTLS{What: "CA bundle", Path: path, Cause: errors.New("no path")}
	}
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrLoadTLS{What: "CA bundle", Path: path, Cause: err}
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, ErrLoadTLS{What: "CA bundle", Path: path, Cause: errors.New("no PEM certificate in the file")}
	}
	return pool, nil
}
