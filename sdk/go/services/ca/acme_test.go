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

package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"
	"time"

	upstream "github.com/jeremyhahn/go-quicbaas/sdk/go"
)

// TestACMETypes_AreUpstreamAliases proves every re-exported ACME type IS the
// upstream type, so a value crosses the boundary without conversion. A
// defined type in place of an alias would be a distinct reflect.Type.
func TestACMETypes_AreUpstreamAliases(t *testing.T) {
	cases := []struct {
		name     string
		got      reflect.Type
		upstream reflect.Type
	}{
		{"ACMEClient", reflect.TypeFor[ACMEClient](), reflect.TypeFor[upstream.ACMEClient]()},
		{"ACMEClientConfig", reflect.TypeFor[ACMEClientConfig](), reflect.TypeFor[upstream.ACMEClientConfig]()},
		{"ACMEClientParams", reflect.TypeFor[ACMEClientParams](), reflect.TypeFor[upstream.ACMEClientParams]()},
		{"ACMECertificateRequest", reflect.TypeFor[ACMECertificateRequest](), reflect.TypeFor[upstream.ACMECertificateRequest]()},
		{"ACMEEnrollmentConfig", reflect.TypeFor[ACMEEnrollmentConfig](), reflect.TypeFor[upstream.ACMEEnrollmentConfig]()},
		{"ACMEOrder", reflect.TypeFor[ACMEOrder](), reflect.TypeFor[upstream.ACMEOrder]()},
		{"ACMEOrderIdentifier", reflect.TypeFor[ACMEOrderIdentifier](), reflect.TypeFor[upstream.ACMEOrderIdentifier]()},
		{"ACMEOrderStatus", reflect.TypeFor[ACMEOrderStatus](), reflect.TypeFor[upstream.ACMEOrderStatus]()},
		{"NewACMEClient", reflect.TypeOf(NewACMEClient), reflect.TypeOf(upstream.NewACMEClient)},
	}
	for _, tc := range cases {
		if tc.got != tc.upstream {
			t.Errorf("%s = %v, want the upstream type %v", tc.name, tc.got, tc.upstream)
		}
	}
	if ACMEErrInvalidConfiguration != upstream.ACMEErrInvalidConfiguration {
		t.Errorf("ACMEErrInvalidConfiguration is not the upstream sentinel")
	}
}

// TestNewACMEClient_IsNotWritable proves NewACMEClient is a declared function
// and not an exported variable, so no importing package can replace the
// constructor for every caller in the process (#3569).
func TestNewACMEClient_IsNotWritable(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "acme.go", nil, 0)
	if err != nil {
		t.Fatalf("parse acme.go: %v", err)
	}
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "NewACMEClient" {
			return
		}
	}
	t.Fatal("NewACMEClient is not declared as a function in acme.go")
}

// TestACMEChallengeTypes_MatchUpstream proves each challenge type and status
// constant carries the upstream value and type, and that the device
// attestation challenge is the wire string device-attest-01.
func TestACMEChallengeTypes_MatchUpstream(t *testing.T) {
	cases := []struct {
		name     string
		got      any
		upstream any
	}{
		{"ACMEChallengeTypeHTTP01", ACMEChallengeTypeHTTP01, upstream.ACMEChallengeTypeHTTP01},
		{"ACMEChallengeTypeDNS01", ACMEChallengeTypeDNS01, upstream.ACMEChallengeTypeDNS01},
		{"ACMEChallengeTypeDeviceAttest01", ACMEChallengeTypeDeviceAttest01, upstream.ACMEChallengeTypeDeviceAttest01},
		{"ACMEChallengeTypeEnroll01", ACMEChallengeTypeEnroll01, upstream.ACMEChallengeTypeEnroll01},
		{"ACMEChallengeTypeEndorse01", ACMEChallengeTypeEndorse01, upstream.ACMEChallengeTypeEndorse01},
		{"ACMEStatusValid", ACMEStatusValid, upstream.ACMEStatusValid},
		{"ACMEStatusPending", ACMEStatusPending, upstream.ACMEStatusPending},
		{"ACMEStatusProcessing", ACMEStatusProcessing, upstream.ACMEStatusProcessing},
		{"ACMEStatusReady", ACMEStatusReady, upstream.ACMEStatusReady},
		{"ACMEStatusInvalid", ACMEStatusInvalid, upstream.ACMEStatusInvalid},
		{"ACMEStatusDeactivated", ACMEStatusDeactivated, upstream.ACMEStatusDeactivated},
		{"ACMEStatusExpired", ACMEStatusExpired, upstream.ACMEStatusExpired},
		{"ACMEStatusRevoked", ACMEStatusRevoked, upstream.ACMEStatusRevoked},
	}
	for _, tc := range cases {
		if tc.got != tc.upstream {
			t.Errorf("%s = %#v, want %#v", tc.name, tc.got, tc.upstream)
		}
	}
	if ACMEChallengeTypeDeviceAttest01 != "device-attest-01" {
		t.Errorf("ACMEChallengeTypeDeviceAttest01 = %q, want %q", ACMEChallengeTypeDeviceAttest01, "device-attest-01")
	}
}

// TestACMEClientConfig_UsableFromSDK builds the client parameters with the
// names of this package only and hands them to NewACMEClient, with no
// network. The upstream constructor also needs account storage, a go-qrdb
// DAO of an upstream ACME account entity that the go-quicbaas SDK does not
// re-export, so this test asserts the constructor's refusals instead of a
// built client: nil params is ACMEErrInvalidConfiguration, and params with a
// config and a signer but no storage are refused without a client.
func TestACMEClientConfig_UsableFromSDK(t *testing.T) {
	client, err := NewACMEClient(nil)
	if !errors.Is(err, ACMEErrInvalidConfiguration) || client != nil {
		t.Fatalf("NewACMEClient(nil) = %v, %v; want nil, ACMEErrInvalidConfiguration", client, err)
	}

	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate account key: %v", err)
	}
	params := &ACMEClientParams{
		AccountEmail:  "device@example.com",
		AccountSigner: signer,
		Config: &ACMEClientConfig{
			DirectoryURL:  "https://ca.example.com/acme/directory",
			Timeout:       5 * time.Second,
			RetryAttempts: 1,
		},
	}
	client, err = NewACMEClient(params)
	if err == nil || client != nil {
		t.Fatalf("NewACMEClient without storage = %v, %v; want nil and a refusal", client, err)
	}
	if errors.Is(err, ACMEErrInvalidConfiguration) {
		t.Fatalf("NewACMEClient without storage refused the config itself: %v", err)
	}

	enrol := ACMEEnrollmentConfig{
		Challenge:    ACMEChallengeTypeDeviceAttest01,
		CommonName:   "device-01",
		PCRSelection: []int{0, 7},
	}
	if enrol.Challenge != "device-attest-01" {
		t.Fatalf("enrolment challenge = %q", enrol.Challenge)
	}
	order := ACMEOrder{Status: ACMEStatusPending, Identifiers: []ACMEOrderIdentifier{{Type: "dns", Value: "device-01.example.com"}}}
	if order.Status != ACMEStatusPending {
		t.Fatalf("order status = %q", order.Status)
	}
}
