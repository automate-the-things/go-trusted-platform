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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/ca/issuance/issuancetest"
)

// readCSR parses the PEM request at path.
func readCSR(t *testing.T, path string) *x509.CertificateRequest {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read csr: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE REQUEST" {
		t.Fatalf("csr file holds no CERTIFICATE REQUEST block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	return csr
}

func TestWriteCSR(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent.key")
	csrPath := filepath.Join(dir, "agent.csr")
	names := []string{"deploy-agent", "node1.example.internal"}

	if err := WriteCSR(keyPath, csrPath, names); err != nil {
		t.Fatalf("WriteCSR: %v", err)
	}

	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key mode = %o, want 600", perm)
	}
	signer := readKey(t, keyPath)
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		t.Fatalf("key is %T, want an ECDSA P-256 key", signer.Public())
	}

	csr := readCSR(t, csrPath)
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("csr signature: %v", err)
	}
	if !slices.Equal(csr.DNSNames, names) {
		t.Fatalf("csr DNS SANs = %q, want %q", csr.DNSNames, names)
	}
	if csr.Subject.CommonName != names[0] {
		t.Fatalf("csr CN = %q, want %q", csr.Subject.CommonName, names[0])
	}
	csrPub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || !csrPub.Equal(pub) {
		t.Fatalf("csr public key is not the written key's")
	}
}

func TestWriteCSRRequiresNames(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent.key")
	err := WriteCSR(keyPath, filepath.Join(dir, "agent.csr"), nil)
	var invalid ErrInvalidTLSConfig
	if !errors.As(err, &invalid) {
		t.Fatalf("WriteCSR(no names) = %v, want ErrInvalidTLSConfig", err)
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("WriteCSR(no names) wrote a key: %v", err)
	}
}

func TestWriteCSRKeepsExistingKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent.key")
	csrPath := filepath.Join(dir, "agent.csr")

	if err := WriteCSR(keyPath, csrPath, []string{"deploy-agent"}); err != nil {
		t.Fatalf("first WriteCSR: %v", err)
	}
	before, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if err := WriteCSR(keyPath, csrPath, []string{"deploy-agent", "renamed"}); err != nil {
		t.Fatalf("second WriteCSR: %v", err)
	}
	after, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("WriteCSR replaced an existing key")
	}
	csr := readCSR(t, csrPath)
	pub := readKey(t, keyPath).Public().(*ecdsa.PublicKey)
	if !pub.Equal(csr.PublicKey) {
		t.Fatalf("second csr does not carry the existing key")
	}
	if !slices.Equal(csr.DNSNames, []string{"deploy-agent", "renamed"}) {
		t.Fatalf("second csr DNS SANs = %q", csr.DNSNames)
	}
}

func TestWriteCSRRefusesUnreadableKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent.key")
	if err := os.WriteFile(keyPath, []byte("not a key"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	err := WriteCSR(keyPath, filepath.Join(dir, "agent.csr"), []string{"deploy-agent"})
	var load ErrLoadTLS
	if !errors.As(err, &load) {
		t.Fatalf("WriteCSR(bad key) = %v, want ErrLoadTLS", err)
	}
}

// readKey parses the PEM private key at path.
func readKey(t *testing.T, path string) *ecdsa.PrivateKey {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("key file holds no PEM block")
	}
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	return key
}

// signWithIssuanceTestCA certifies the request at csrPath with the root
// and key of an issuancetest CA, keeping the request's DNS SANs, and
// writes the certificate next to it. issuancetest.CA.SignCSR keeps only the
// subject, so the SANs the agent and the client check would be lost.
func signWithIssuanceTestCA(t *testing.T, ca *issuancetest.CA, csrPath, certPath string, usage x509.ExtKeyUsage) {
	t.Helper()
	csr := readCSR(t, csrPath)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      csr.Subject,
		DNSNames:     csr.DNSNames,
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Root, csr.PublicKey, ca.Key)
	if err != nil {
		t.Fatalf("sign csr: %v", err)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatalf("write cert: %v", err)
	}
}

func TestCSRSignedByIssuanceTestCAConnects(t *testing.T) {
	ca := issuancetest.NewCA(t)
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Root.Raw}), 0o644); err != nil {
		t.Fatalf("write ca: %v", err)
	}

	agentKey := filepath.Join(dir, "agent.key")
	agentCSR := filepath.Join(dir, "agent.csr")
	agentCert := filepath.Join(dir, "agent.pem")
	if err := WriteCSR(agentKey, agentCSR, []string{testServerName}); err != nil {
		t.Fatalf("WriteCSR(agent): %v", err)
	}
	signWithIssuanceTestCA(t, ca, agentCSR, agentCert, x509.ExtKeyUsageServerAuth)

	clientKey := filepath.Join(dir, "deployer.key")
	clientCSR := filepath.Join(dir, "deployer.csr")
	clientCert := filepath.Join(dir, "deployer.pem")
	if err := WriteCSR(clientKey, clientCSR, []string{testDeployerName}); err != nil {
		t.Fatalf("WriteCSR(deployer): %v", err)
	}
	signWithIssuanceTestCA(t, ca, clientCSR, clientCert, x509.ExtKeyUsageClientAuth)

	serverConf, err := ServerTLSConfig(agentCert, agentKey, caPath)
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	srv, err := NewServer(serverConf, []string{testDeployerName}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, pc) }()
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
		<-done
		_ = pc.Close()
	})

	clientConf, err := ClientTLSConfig(clientCert, clientKey, caPath, testServerName)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	c, err := NewClient(pc.LocalAddr().String(), clientConf)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.Connect(testCtx(t)); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	out, err := c.Run(testCtx(t), "printf ok")
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if out != "ok" {
		t.Fatalf("Run output = %q, want %q", out, "ok")
	}
}
