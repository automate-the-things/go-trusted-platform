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

//go:build integration

package luks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/app/backends"
	"github.com/jeremyhahn/go-trusted-platform/pkg/fips"
	lukssdk "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/luks"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// The tests in this file check the suite's own helpers. They need no daemon,
// loop device, authenticator or TPM.

// shellError runs script and returns its error, as CLIAdapter and
// TestPassphrase wrap one.
func shellError(t *testing.T, ctx context.Context, script string) error {
	t.Helper()
	out, err := exec.CommandContext(ctx, "sh", "-c", script).CombinedOutput()
	if err == nil {
		t.Fatalf("sh -c %q succeeded", script)
	}
	return fmt.Errorf("%w: %s", err, out)
}

func grpcError(code codes.Code, sentinel error) error {
	return ErrCallFailed{Protocol: "gRPC", Method: "Enroll", Err: status.Error(code, sentinel.Error())}
}

func quicError(code byte, sentinel error) error {
	return ErrCallFailed{Protocol: "QUIC", Method: "Enroll", Err: quicStatusError{Status: code, Message: sentinel.Error()}}
}

func cliError(t *testing.T, code codes.Code, sentinel error) error {
	t.Helper()
	line := "Error: " + status.Error(code, sentinel.Error()).Error()
	return ErrCallFailed{Protocol: "CLI", Method: "Enroll",
		Err: shellError(t, context.Background(), "echo '"+line+"' >&2; exit 1")}
}

func TestIsHardwareRefusal(t *testing.T) {
	unavailable := backends.ErrLUKSHardwareUnavailable
	cases := []struct {
		name  string
		err   error
		fido2 bool
		tpm   bool
	}{
		{"nil", nil, false, false},
		{"gRPC unavailable hardware", grpcError(codes.Unavailable, unavailable), true, true},
		{"SDK unavailable hardware", &lukssdk.ErrEnrollTPMFailed{Cause: status.Error(codes.Unavailable, unavailable.Error())}, true, true},
		{"gRPC internal hardware", grpcError(codes.Internal, unavailable), false, false},
		{"gRPC unavailable without a sentinel", grpcError(codes.Unavailable, errors.New("connection refused")), false, false},
		{"gRPC FIDO2 not wired", grpcError(codes.Unavailable, backends.ErrLUKSFIDO2NotWired), true, false},
		{"gRPC TPM not wired", grpcError(codes.Unavailable, backends.ErrLUKSTPMNotWired), false, true},
		{"QUIC unavailable hardware", quicError(quicwire.StatusUnavailable, unavailable), true, true},
		{"QUIC other status", quicError(quicwire.StatusUnavailable+1, unavailable), false, false},
		{"CLI unavailable hardware", cliError(t, codes.Unavailable, unavailable), true, true},
		{"CLI internal hardware", cliError(t, codes.Internal, unavailable), false, false},
		{"no transport status", unavailable, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isFIDO2HardwareRefusal(tc.err); got != tc.fido2 {
				t.Errorf("isFIDO2HardwareRefusal(%v) = %v, want %v", tc.err, got, tc.fido2)
			}
			if got := isTPMHardwareRefusal(tc.err); got != tc.tpm {
				t.Errorf("isTPMHardwareRefusal(%v) = %v, want %v", tc.err, got, tc.tpm)
			}
		})
	}
}

// The MCP server answers a refusal as a JSON-RPC error whose code is the class
// of the refusal, so the adapter must keep the code.
func TestIsHardwareRefusal_MCPAnswer(t *testing.T) {
	for class, want := range map[codes.Code]bool{codes.Unavailable: true, codes.Internal: false} {
		t.Run(class.String(), func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if err := json.NewEncoder(w).Encode(jsonRPCResponse{JSONRPC: "2.0", ID: 1, Error: &jsonRPCError{
					Code: mcpwire.CodeForClass(class), Message: backends.ErrLUKSHardwareUnavailable.Error(),
				}}); err != nil {
					t.Errorf("encode the answer: %v", err)
				}
			}))
			defer srv.Close()
			m := &MCPAdapter{endpoint: srv.URL, httpClient: srv.Client()}

			_, err := m.EnrollTPM(context.Background(), &lukssdk.EnrollTPMRequest{Device: cannedDevice})
			if got := isTPMHardwareRefusal(err); got != want {
				t.Errorf("isTPMHardwareRefusal(%v) = %v, want %v", err, got, want)
			}
			_, err = m.EnrollFIDO2(context.Background(), &lukssdk.EnrollFIDO2Request{Device: cannedDevice})
			if got := isFIDO2HardwareRefusal(err); got != want {
				t.Errorf("isFIDO2HardwareRefusal(%v) = %v, want %v", err, got, want)
			}
		})
	}
}

func TestFIDO2Credential(t *testing.T) {
	t.Setenv(EnvLUKSFIDO2CredentialID, "")
	if id, issued := fido2Credential(); id != unissuedFIDO2CredentialID || issued {
		t.Errorf("unset: fido2Credential() = %q, %v", id, issued)
	}
	t.Setenv(EnvLUKSFIDO2CredentialID, "abcd")
	if id, issued := fido2Credential(); id != "abcd" || !issued {
		t.Errorf("set: fido2Credential() = %q, %v", id, issued)
	}
}

func TestCheckFIDO2Enrolment(t *testing.T) {
	refusal := grpcError(codes.Unavailable, backends.ErrLUKSHardwareUnavailable)
	unknown := grpcError(codes.Internal, backends.ErrLUKSFIDO2DeriveFailed)
	cases := []struct {
		name   string
		issued bool
		err    error
		ok     bool
	}{
		{"issued enrolled", true, nil, true},
		{"issued refused", true, refusal, false},
		{"issued failed", true, unknown, false},
		{"unissued enrolled", false, nil, false},
		{"unissued refused", false, refusal, true},
		{"unissued unknown to an authenticator", false, unknown, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkFIDO2Enrolment(tc.issued, tc.err); (err == nil) != tc.ok {
				t.Errorf("checkFIDO2Enrolment(%v, %v) = %v, want ok = %v", tc.issued, tc.err, err, tc.ok)
			}
		})
	}
}

// Slot 0 must be one the FIPS policy lets the daemon rotate.
func TestLUKSFormatArgs_FIPSApproved(t *testing.T) {
	args := luksFormatArgs("/dev/loop0")
	value := func(flag string) string {
		i := slices.Index(args, flag)
		if i < 0 || i+1 >= len(args) {
			t.Fatalf("luksFormat arguments %v have no %s", args, flag)
		}
		return args[i+1]
	}
	if err := fips.ValidateKeyslotForMode(value("--pbkdf"), value("--hash"), true); err != nil {
		t.Errorf("slot 0 is refused in FIPS mode: %v", err)
	}
	if args[len(args)-1] != "/dev/loop0" {
		t.Errorf("luksFormat arguments %v do not end with the device", args)
	}
}

func TestIsBadPassphrase(t *testing.T) {
	ctx := context.Background()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"wrong passphrase", shellError(t, ctx, "exit 2"), true},
		{"other status", shellError(t, ctx, "exit 1"), false},
		{"killed", shellError(t, ctx, "kill -9 $$"), false},
		{"not started", shellError(t, cancelled, "exit 2"), false},
		{"not a command error", errors.New("exit status 2"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isBadPassphrase(tc.err); got != tc.want {
				t.Errorf("isBadPassphrase(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
