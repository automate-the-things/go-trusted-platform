package daemon

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log/slog"
	"math/big"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestBoost_IDevIDGRPCService_CertToProto_NilCert(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewIDevIDGRPCService(logger)

	result := svc.certToProto(nil)
	if result != nil {
		t.Fatal("expected nil for nil cert")
	}
}

func TestBoost_IDevIDGRPCService_CertToProto_ValidCert(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewIDevIDGRPCService(logger)

	// Generate a self-signed test certificate
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject: pkix.Name{
			CommonName: "test-device",
		},
		Issuer: pkix.Name{
			CommonName: "test-ca",
		},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}

	proto := svc.certToProto(cert)
	if proto == nil {
		t.Fatal("expected non-nil proto")
	}
	if proto.SubjectCn != "test-device" {
		t.Fatalf("expected subject CN test-device, got %s", proto.SubjectCn)
	}
	if proto.KeyType != "ECDSA" {
		t.Fatalf("expected key type ECDSA, got %s", proto.KeyType)
	}
	if len(proto.Pem) == 0 {
		t.Fatal("expected non-empty PEM")
	}
	if len(proto.Der) == 0 {
		t.Fatal("expected non-empty DER")
	}
	if proto.Fingerprint == "" {
		t.Fatal("expected non-empty fingerprint")
	}
	if proto.SerialNumber != "12345" {
		t.Fatalf("expected serial 12345, got %s", proto.SerialNumber)
	}
}

func TestBoost_IDevIDGRPCService_MapTPM2Error_NilError(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewIDevIDGRPCService(logger)

	result := svc.mapTPM2Error(nil, "test")
	if result != nil {
		t.Fatal("expected nil for nil error")
	}
}

func TestBoost_IDevIDGRPCService_MapTPM2Error_Patterns(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewIDevIDGRPCService(logger)

	tests := []struct {
		name     string
		errMsg   string
		expected codes.Code
	}{
		{"not-found", "key not found", codes.NotFound},
		{"does-not-exist", "handle does not exist", codes.NotFound},
		{"no-such", "no such object", codes.NotFound},
		{"already-exists", "key already exists", codes.AlreadyExists},
		{"duplicate", "duplicate entry", codes.AlreadyExists},
		{"invalid", "invalid argument", codes.InvalidArgument},
		{"malformed", "malformed key", codes.InvalidArgument},
		{"permission", "permission denied", codes.PermissionDenied},
		{"unauthorized", "unauthorized access", codes.PermissionDenied},
		{"forbidden", "forbidden operation", codes.PermissionDenied},
		{"timeout", "operation timeout", codes.DeadlineExceeded},
		{"deadline", "deadline exceeded", codes.DeadlineExceeded},
		{"unavailable", "tpm unavailable", codes.Unavailable},
		{"not-ready", "device not ready", codes.Unavailable},
		{"default", "some random error", codes.Internal},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := svc.mapTPM2Error(ErrServiceNotAvailable{Service: tc.errMsg}, "op")
			if err == nil {
				t.Fatal("expected non-nil error")
			}
			if status.Code(err) != tc.expected {
				t.Fatalf("expected %v, got %v", tc.expected, status.Code(err))
			}
		})
	}
}
