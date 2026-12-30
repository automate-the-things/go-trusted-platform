package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// cov964PKI holds the PEM files of an in-memory CA and a client
// certificate it signed, written under a test temp directory.
type cov964PKI struct {
	caCert     string
	clientCert string
	clientKey  string
}

// cov964WritePEM writes one PEM block to dir/name and returns the path.
func cov964WritePEM(t *testing.T, dir, name, blockType string, der []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// cov964NewPKI generates a CA and a client certificate in memory.
func cov964NewPKI(t *testing.T) cov964PKI {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cov964 CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "cov964 client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caTemplate, &clientKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create client certificate: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(clientKey)
	if err != nil {
		t.Fatalf("marshal client key: %v", err)
	}

	return cov964PKI{
		caCert:     cov964WritePEM(t, dir, "ca.pem", "CERTIFICATE", caDER),
		clientCert: cov964WritePEM(t, dir, "client.pem", "CERTIFICATE", clientDER),
		clientKey:  cov964WritePEM(t, dir, "client-key.pem", "EC PRIVATE KEY", keyDER),
	}
}

func TestCov964BuildTLSConfigModes(t *testing.T) {
	pki := cov964NewPKI(t)

	t.Run("no files means no TLS", func(t *testing.T) {
		cfg, err := buildTLSConfig("", "", "")
		if err != nil || cfg != nil {
			t.Fatalf("buildTLSConfig() = %v, %v, want nil, nil", cfg, err)
		}
	})

	t.Run("CA only verifies the server without a client certificate", func(t *testing.T) {
		cfg, err := buildTLSConfig(pki.caCert, "", "")
		if err != nil {
			t.Fatalf("buildTLSConfig() error = %v", err)
		}
		if cfg.RootCAs == nil {
			t.Error("RootCAs is nil")
		}
		if len(cfg.Certificates) != 0 {
			t.Errorf("Certificates = %d, want 0", len(cfg.Certificates))
		}
		if cfg.MinVersion != tls.VersionTLS13 {
			t.Errorf("MinVersion = %x, want TLS 1.3", cfg.MinVersion)
		}
	})

	t.Run("mutual TLS carries the client certificate", func(t *testing.T) {
		cfg, err := buildTLSConfig(pki.caCert, pki.clientCert, pki.clientKey)
		if err != nil {
			t.Fatalf("buildTLSConfig() error = %v", err)
		}
		if cfg.RootCAs == nil {
			t.Error("RootCAs is nil")
		}
		if len(cfg.Certificates) != 1 {
			t.Fatalf("Certificates = %d, want 1", len(cfg.Certificates))
		}
		leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatalf("parse client certificate: %v", err)
		}
		if leaf.Subject.CommonName != "cov964 client" {
			t.Errorf("client CN = %q, want %q", leaf.Subject.CommonName, "cov964 client")
		}
	})

	t.Run("client certificate without its key fails", func(t *testing.T) {
		cfg, err := buildTLSConfig(pki.caCert, pki.clientCert, "")
		if err == nil {
			t.Fatalf("buildTLSConfig() = %v, want an error", cfg)
		}
		if cfg != nil {
			t.Errorf("buildTLSConfig() config = %v on error, want nil", cfg)
		}
	})

	t.Run("missing client certificate file fails", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent.pem")
		if cfg, err := buildTLSConfig(pki.caCert, missing, pki.clientKey); err == nil {
			t.Fatalf("buildTLSConfig() = %v, want an error", cfg)
		}
	})
}

func TestCov964BuildCACertOnlyTLSConfigErrors(t *testing.T) {
	dir := t.TempDir()
	malformed := filepath.Join(dir, "malformed.pem")
	if err := os.WriteFile(malformed, []byte("not a certificate"), 0600); err != nil {
		t.Fatalf("write malformed PEM: %v", err)
	}
	missing := filepath.Join(dir, "absent.pem")

	t.Run("missing file", func(t *testing.T) {
		_, err := buildCACertOnlyTLSConfig(missing)
		var loadErr ErrTLSCACertLoadFailed
		if !errors.As(err, &loadErr) {
			t.Fatalf("error = %v, want ErrTLSCACertLoadFailed", err)
		}
		if loadErr.Path != missing {
			t.Errorf("Path = %q, want %q", loadErr.Path, missing)
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("errors.Is(fs.ErrNotExist) = false for %v", err)
		}
	})

	t.Run("malformed PEM", func(t *testing.T) {
		_, err := buildCACertOnlyTLSConfig(malformed)
		var invalidErr ErrTLSCACertInvalid
		if !errors.As(err, &invalidErr) {
			t.Fatalf("error = %v, want ErrTLSCACertInvalid", err)
		}
		if invalidErr.Path != malformed {
			t.Errorf("Path = %q, want %q", invalidErr.Path, malformed)
		}
	})
}

func TestCov964ResolveContextQuicBaaSTLS(t *testing.T) {
	pki := cov964NewPKI(t)

	tests := []struct {
		name      string
		ctx       *Context
		wantTLS   bool
		wantCerts int
	}{
		{
			name: "local context uses the quicbaas files",
			ctx: &Context{Type: ContextTypeLocal, Local: &LocalContext{
				QuicBaaSCACert: pki.caCert, QuicBaaSClientCert: pki.clientCert, QuicBaaSClientKey: pki.clientKey,
			}},
			wantTLS:   true,
			wantCerts: 1,
		},
		{
			name:      "remote context uses its own files",
			ctx:       &Context{Type: ContextTypeRemote, Remote: &RemoteContext{CACert: pki.caCert}},
			wantTLS:   true,
			wantCerts: 0,
		},
		{
			name: "remote context without its section has no TLS",
			ctx:  &Context{Type: ContextTypeRemote},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := resolveContextQuicBaaSTLS(tt.ctx)
			if err != nil {
				t.Fatalf("resolveContextQuicBaaSTLS() error = %v", err)
			}
			if (cfg != nil) != tt.wantTLS {
				t.Fatalf("config present = %v, want %v", cfg != nil, tt.wantTLS)
			}
			if cfg != nil && len(cfg.Certificates) != tt.wantCerts {
				t.Errorf("Certificates = %d, want %d", len(cfg.Certificates), tt.wantCerts)
			}
		})
	}
}

func TestCov964ResolveContextQuicBaaSTLSPropagatesError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.pem")
	ctx := &Context{Type: ContextTypeLocal, Local: &LocalContext{QuicBaaSCACert: missing}}

	_, err := resolveContextQuicBaaSTLS(ctx)
	var loadErr ErrTLSCACertLoadFailed
	if !errors.As(err, &loadErr) {
		t.Fatalf("error = %v, want ErrTLSCACertLoadFailed", err)
	}
}
