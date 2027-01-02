package secureboot

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadModuleSigningKey_MissingFileUnwrapsNotExist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.pem")
	_, err := LoadModuleSigningKey(path)

	var notFound ErrModuleKeyNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("err = %v, want ErrModuleKeyNotFound", err)
	}
	if notFound.Path != path {
		t.Fatalf("Path = %q, want %q", notFound.Path, path)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want it to wrap fs.ErrNotExist", err)
	}
}

func TestLoadModuleSigningKey_MalformedBundles(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, MinModuleKeyBits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	junk := []byte{0x30, 0x03, 0x02, 0x01, 0x00}

	tests := []struct {
		name       string
		data       []byte
		wantReason string
	}{
		{
			name:       "invalid PKCS#8 key",
			data:       pem.EncodeToMemory(&pem.Block{Type: pemTypePrivateKey, Bytes: junk}),
			wantReason: "invalid PKCS#8 private key",
		},
		{
			name:       "invalid PKCS#1 key",
			data:       pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: junk}),
			wantReason: "invalid PKCS#1 private key",
		},
		{
			name:       "invalid certificate",
			data:       append(append([]byte{}, pkcs1...), pem.EncodeToMemory(&pem.Block{Type: pemTypeCertificate, Bytes: junk})...),
			wantReason: "invalid certificate",
		},
		{
			name:       "PKCS#1 key without certificate",
			data:       pkcs1,
			wantReason: "no certificate PEM block found",
		},
		{
			name:       "no PEM at all",
			data:       []byte("not pem"),
			wantReason: "no private key PEM block found",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "bundle.pem")
			if err := os.WriteFile(path, tc.data, 0600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			_, err := LoadModuleSigningKey(path)
			var malformed ErrModuleKeyMalformed
			if !errors.As(err, &malformed) {
				t.Fatalf("err = %v, want ErrModuleKeyMalformed", err)
			}
			if !strings.HasPrefix(malformed.Reason, tc.wantReason) {
				t.Fatalf("Reason = %q, want prefix %q", malformed.Reason, tc.wantReason)
			}
		})
	}
}

func TestWriteModuleSigningBundle_WriteFailures(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, MinModuleKeyBits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	cert, err := buildModuleSigningCert(key, "cov964", "", "", 1)
	if err != nil {
		t.Fatalf("buildModuleSigningCert: %v", err)
	}

	tests := []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{
			name: "parent is a regular file",
			setup: func(t *testing.T) string {
				parent := filepath.Join(t.TempDir(), "file")
				if err := os.WriteFile(parent, nil, 0600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				return filepath.Join(parent, "sub", "bundle.pem")
			},
		},
		{
			name: "path is a directory",
			setup: func(t *testing.T) string {
				return t.TempDir()
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := writeModuleSigningBundle(tc.setup(t), key, cert)
			if !errors.Is(err, ErrWriteFailed) {
				t.Fatalf("err = %v, want ErrWriteFailed", err)
			}
			var sc *SentinelCauseError
			if !errors.As(err, &sc) || sc.Cause == nil {
				t.Fatalf("err = %v, want a SentinelCauseError with a cause", err)
			}
		})
	}
}

func TestGenerateModuleSigningKey_UnwritablePath(t *testing.T) {
	_, err := GenerateModuleSigningKey(t.Context(), &ModuleSigningKeyConfig{
		Path:    t.TempDir(),
		KeyBits: MinModuleKeyBits,
		Force:   true,
	})
	if !errors.Is(err, ErrWriteFailed) {
		t.Fatalf("err = %v, want ErrWriteFailed", err)
	}
}
