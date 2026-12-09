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

package quic

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

// stubPeerChecker records the certificate principal it is asked about and
// answers a fixed verdict. It lives in this untagged file so every tag set
// that builds the package tests has it (auth_test.go is codec_msgpack only).
type stubPeerChecker struct {
	allowed bool
	err     error
	asked   *platformtoken.AuthorizedContext
	calls   int
}

func (c *stubPeerChecker) CheckPeerPermission(_ context.Context, authCtx *platformtoken.AuthorizedContext, _, _ string) (bool, error) {
	c.asked = authCtx
	c.calls++
	return c.allowed, c.err
}

// peerAuthenticatorStub is a PeerAuthenticator test double.
type peerAuthenticatorStub struct {
	authCtx  *platformtoken.AuthorizedContext
	err      error
	gotChain []*x509.Certificate
	calls    int
}

func (s *peerAuthenticatorStub) AuthenticatePeer(ctx context.Context, chain []*x509.Certificate) (*platformtoken.AuthorizedContext, error) {
	s.calls++
	s.gotChain = chain
	if s.err != nil {
		return nil, s.err
	}
	return s.authCtx, nil
}

func peerContext(state *tls.ConnectionState) context.Context {
	return WithConnectionTLS(context.Background(), state)
}

func TestAuthenticateRequest_PeerAuthenticator_AttachesPrincipal(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf")}
	want := &platformtoken.AuthorizedContext{Subject: "admin", Scopes: []string{"*:*"}}
	stub := &peerAuthenticatorStub{authCtx: want}
	// The peer checker (the IAM PEP in the daemon) decides the certificate
	// principal; its wildcard scope does not (#2016).
	mw := NewAuthMiddleware(WithQUICPeerAuthenticator(stub), WithQUICRequireAuth(true),
		WithQUICPeerAuthorizationChecker(&stubPeerChecker{allowed: true}))

	ctx, resp := mw.AuthenticateRequest(peerContext(&tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{leaf}},
	}), &quicwire.Request{Opcode: quicwire.OpPIVCategory})
	if resp != nil {
		t.Fatalf("authenticate failed: status=%d payload=%s", resp.Status, resp.Payload)
	}
	if stub.calls != 1 || len(stub.gotChain) != 1 || stub.gotChain[0] != leaf {
		t.Fatalf("authenticator not given the verified chain; calls=%d chain=%v", stub.calls, stub.gotChain)
	}
	got, ok := AuthorizedContextFromContext(ctx)
	if !ok || got != want {
		t.Fatal("AuthorizedContext not stashed in context")
	}
	if resp := AuthorizeSubOpcode(ctx, PIVSubOpcodePermissions, quicwire.PIVSubGenerate); resp != nil {
		t.Errorf("authenticated operator refused: status=%d payload=%s", resp.Status, resp.Payload)
	}
}

// TestGuardRequest_PeerDecisionReusedBySubOpcode checks that a phase-3.5
// handler's AuthorizeSubOpcode reuses the decision GuardRequest made for the
// same sub-opcode instead of asking the PEP a second time, and still asks it
// for a permission GuardRequest did not decide (#2082 review).
func TestGuardRequest_PeerDecisionReusedBySubOpcode(t *testing.T) {
	leaf := &x509.Certificate{Raw: []byte("leaf")}
	stub := &peerAuthenticatorStub{authCtx: &platformtoken.AuthorizedContext{Subject: "7001", TenantID: "acme"}}
	checker := &stubPeerChecker{allowed: true}
	mw := NewAuthMiddleware(WithQUICPeerAuthenticator(stub), WithQUICRequireAuth(true),
		WithQUICPeerAuthorizationChecker(checker))

	ctx, resp := mw.GuardRequest(peerContext(&tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{leaf}},
	}), &quicwire.Request{Opcode: quicwire.OpPIVCategory, Payload: []byte{quicwire.PIVSubGenerate}})
	if resp != nil {
		t.Fatalf("guard refused: status=%d payload=%s", resp.Status, resp.Payload)
	}
	if checker.calls != 1 {
		t.Fatalf("GuardRequest asked the PEP %d times, want 1", checker.calls)
	}
	if resp := AuthorizeSubOpcode(ctx, PIVSubOpcodePermissions, quicwire.PIVSubGenerate); resp != nil {
		t.Fatalf("decided sub-opcode refused: status=%d payload=%s", resp.Status, resp.Payload)
	}
	if checker.calls != 1 {
		t.Errorf("AuthorizeSubOpcode asked the PEP again for the decided permission: %d calls", checker.calls)
	}

	// A permission GuardRequest did not decide is still asked, and a denial
	// there refuses.
	other := map[byte]OpcodePermission{1: {Resource: "device", Action: "delete"}}
	checker.allowed = false
	if resp := AuthorizeSubOpcode(ctx, other, 1); resp == nil {
		t.Error("an undecided permission was allowed without the PEP")
	}
	if checker.calls != 2 {
		t.Errorf("undecided permission: PEP calls = %d, want 2", checker.calls)
	}
}

// Only the chain the TLS stack verified is a credential: certificates the
// client merely presented, or no TLS state at all, authenticate nobody.
func TestAuthenticateRequest_PeerAuthenticator_NoVerifiedChainIsUnauthorized(t *testing.T) {
	presented := &x509.Certificate{Raw: []byte("unverified")}
	cases := map[string]context.Context{
		"no connection state":  context.Background(),
		"nil connection state": peerContext(nil),
		"unverified peer cert": peerContext(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{presented}}),
		"empty verified chain": peerContext(&tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{}}}),
	}
	for name, ctx := range cases {
		t.Run(name, func(t *testing.T) {
			stub := &peerAuthenticatorStub{authCtx: &platformtoken.AuthorizedContext{Scopes: []string{"*:*"}}}
			mw := NewAuthMiddleware(WithQUICPeerAuthenticator(stub), WithQUICRequireAuth(true))

			out, resp := mw.AuthenticateRequest(ctx, &quicwire.Request{Opcode: quicwire.OpPIVCategory})
			if resp == nil || resp.Status != quicwire.StatusUnauthorized {
				t.Fatalf("resp = %+v, want Unauthorized", resp)
			}
			if string(resp.Payload) != (ErrMissingClientCertificate{}).Error() {
				t.Errorf("payload = %q", resp.Payload)
			}
			if stub.calls != 0 {
				t.Error("the authenticator ran without a verified chain")
			}
			if _, ok := AuthorizedContextFromContext(out); ok {
				t.Error("a principal was attached without a verified chain")
			}
		})
	}
}

func TestAuthenticateRequest_PeerAuthenticator_RejectionIsUnauthorized(t *testing.T) {
	stub := &peerAuthenticatorStub{err: errors.New("revoked")}
	mw := NewAuthMiddleware(WithQUICPeerAuthenticator(stub), WithQUICRequireAuth(true))

	ctx, resp := mw.AuthenticateRequest(peerContext(&tls.ConnectionState{
		VerifiedChains: [][]*x509.Certificate{{{Raw: []byte("leaf")}}},
	}), &quicwire.Request{Opcode: quicwire.OpPIVCategory})
	if resp == nil || resp.Status != quicwire.StatusUnauthorized {
		t.Fatalf("resp = %+v, want Unauthorized", resp)
	}
	if !strings.Contains(string(resp.Payload), "client certificate authentication failed: revoked") {
		t.Errorf("payload = %q", resp.Payload)
	}
	if _, ok := AuthorizedContextFromContext(ctx); ok {
		t.Error("a principal was attached for a rejected certificate")
	}
}

func TestErrPeerAuthenticationFailed_UnwrapsCause(t *testing.T) {
	cause := errors.New("expired")
	err := error(ErrPeerAuthenticationFailed{Cause: cause})
	if !errors.Is(err, cause) {
		t.Error("cause not reachable through errors.Is")
	}
	if got := (ErrPeerAuthenticationFailed{}).Error(); got != "client certificate authentication failed" {
		t.Errorf("Error() without cause = %q", got)
	}
}
