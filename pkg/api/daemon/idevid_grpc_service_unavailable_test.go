package daemon

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func TestBoost_IDevIDGRPCService_NewAndSetTPM2Service(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewIDevIDGRPCService(logger)
	if svc == nil {
		t.Fatal("expected non-nil IDevIDGRPCService")
	}
	// SetTPM2Service with nil should not panic
	svc.SetTPM2Service(nil)
}

func TestBoost_IDevIDGRPCService_NilTPM_AllMethods(t *testing.T) {
	logger := logging.NewLogger(slog.LevelError, io.Discard)
	svc := NewIDevIDGRPCService(logger)
	ctx := context.Background()

	tests := []struct {
		name string
		fn   func() error
	}{
		{"GenerateIDevID", func() error {
			_, err := svc.GenerateIDevID(ctx, &platformv1.GenerateIDevIDRequest{})
			return err
		}},
		{"GetIDevIDInfo", func() error {
			_, err := svc.GetIDevIDInfo(ctx, &platformv1.GetIDevIDInfoRequest{})
			return err
		}},
		{"HasIDevID", func() error {
			_, err := svc.HasIDevID(ctx, &platformv1.HasIDevIDRequest{})
			return err
		}},
		{"DeleteIDevID", func() error {
			_, err := svc.DeleteIDevID(ctx, &platformv1.DeleteIDevIDRequest{})
			return err
		}},
		{"GenerateIAK", func() error {
			_, err := svc.GenerateIAK(ctx, &platformv1.GenerateIAKRequest{})
			return err
		}},
		{"GetIAKInfo", func() error {
			_, err := svc.GetIAKInfo(ctx, &platformv1.GetIAKInfoRequest{})
			return err
		}},
		{"HasIAK", func() error {
			_, err := svc.HasIAK(ctx, &platformv1.HasIAKRequest{})
			return err
		}},
		{"DeleteIAK", func() error {
			_, err := svc.DeleteIAK(ctx, &platformv1.DeleteIAKRequest{})
			return err
		}},
		{"CreateIDevIDCSR", func() error {
			_, err := svc.CreateIDevIDCSR(ctx, &platformv1.CreateIDevIDCSRRequest{})
			return err
		}},
		{"CreateIAKCSR", func() error {
			_, err := svc.CreateIAKCSR(ctx, &platformv1.CreateIAKCSRRequest{})
			return err
		}},
		{"InstallIDevIDCertificate", func() error {
			_, err := svc.InstallIDevIDCertificate(ctx, &platformv1.InstallIDevIDCertificateRequest{})
			return err
		}},
		{"InstallIAKCertificate", func() error {
			_, err := svc.InstallIAKCertificate(ctx, &platformv1.InstallIAKCertificateRequest{})
			return err
		}},
		{"GetIDevIDCertificate", func() error {
			_, err := svc.GetIDevIDCertificate(ctx, &platformv1.GetIDevIDCertificateRequest{})
			return err
		}},
		{"GetIAKCertificate", func() error {
			_, err := svc.GetIAKCertificate(ctx, &platformv1.GetIAKCertificateRequest{})
			return err
		}},
		{"DeleteIDevIDCertificate", func() error {
			_, err := svc.DeleteIDevIDCertificate(ctx, &platformv1.DeleteIDevIDCertificateRequest{})
			return err
		}},
		{"DeleteIAKCertificate", func() error {
			_, err := svc.DeleteIAKCertificate(ctx, &platformv1.DeleteIAKCertificateRequest{})
			return err
		}},
		{"GetDeviceAttributes", func() error {
			_, err := svc.GetDeviceAttributes(ctx, &platformv1.GetDeviceAttributesRequest{})
			return err
		}},
		{"FlushTransientContexts", func() error {
			_, err := svc.FlushTransientContexts(ctx, &platformv1.FlushTransientContextsRequest{})
			return err
		}},
		{"ActivateCredential", func() error {
			_, err := svc.ActivateCredential(ctx, &platformv1.ActivateCredentialRequest{})
			return err
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if err == nil {
				t.Fatal("expected error for nil TPM2 service")
			}
			if status.Code(err) != codes.FailedPrecondition {
				t.Fatalf("expected FailedPrecondition, got %v: %v", status.Code(err), err)
			}
		})
	}
}
