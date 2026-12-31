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

package bmc

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc/bmctest"
)

// replaceTestCertPEM returns a self-signed leaf for bmc.example.test as PEM.
func replaceTestCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2040),
		Subject:      pkix.Name{CommonName: "bmc.example.test"},
		DNSNames:     []string{"bmc.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// fakeCertTrust records the trust-transition calls and how many BMC
// replaces had happened when each ran.
type fakeCertTrust struct {
	mgr *fakeCertManager

	beforeErr, afterErr error

	beforeCalls, afterCalls     int
	replacesAtBefore            int
	replacesAtAfter             int
	beforeProfile, afterProfile uint64
	beforeLeaf, afterLeaf       *x509.Certificate
	beforeCfg, afterCfg         *Config
}

func (f *fakeCertTrust) BeforeReplace(_ context.Context, profileID uint64, cfg *Config, leaf *x509.Certificate) error {
	f.beforeCalls++
	f.replacesAtBefore = f.mgr.replaceCalls
	f.beforeProfile, f.beforeLeaf, f.beforeCfg = profileID, leaf, cfg
	return f.beforeErr
}

func (f *fakeCertTrust) AfterReplace(_ context.Context, profileID uint64, cfg *Config, leaf *x509.Certificate) error {
	f.afterCalls++
	f.replacesAtAfter = f.mgr.replaceCalls
	f.afterProfile, f.afterLeaf, f.afterCfg = profileID, leaf, cfg
	return f.afterErr
}

// newTrustService builds a Service for profile 4 whose cert manager is a
// fake, with trust as its CertTrust (nil for none).
func newTrustService(t *testing.T, fake *fakeCertManager, trust CertTrustTransition) *Service {
	t.Helper()
	withTempRegistry(t, map[CertBackend]CertManagerFactory{
		CertBackendRedfish: func(*Config, *slog.Logger) (ManagedCertificateManager, error) { return fake, nil },
	})
	cfg := baseCfg("bmc.example.test", 443, nil)
	cfg.Certificate, cfg.Key = certBlockWithChallenge("dns-01")
	cfg.Backend = CertBackendRedfish
	params := ServiceParams{
		Factory:   &MockClientFactory{},
		Profiles:  &mockProfileStore{configs: map[uint64]*Config{4: cfg}},
		CertTrust: trust,
	}
	svc, err := NewService(params)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

// Without a trust transition the replace would leave the pin, the TLSA
// records and the enrollment on the old certificate, so it is refused
// before the BMC is touched.
func TestService_ReplaceWebCertificate_NoTrustTransitionRefused(t *testing.T) {
	fake := &fakeCertManager{backend: CertBackendRedfish}
	svc := newTrustService(t, fake, nil)

	err := svc.ReplaceWebCertificate(context.Background(), 4, replaceTestCertPEM(t), []byte("key"))
	var want ErrCertTrustTransitionUnavailable
	if !errors.As(err, &want) || want.ProfileID != 4 {
		t.Fatalf("err = %v, want ErrCertTrustTransitionUnavailable{ProfileID: 4}", err)
	}
	if fake.replaceCalls != 0 {
		t.Errorf("replaceCalls = %d, want 0", fake.replaceCalls)
	}
}

func TestService_ReplaceWebCertificate_RunsTrustTransitionAroundDeploy(t *testing.T) {
	fake := &fakeCertManager{backend: CertBackendRedfish}
	trust := &fakeCertTrust{mgr: fake}
	svc := newTrustService(t, fake, trust)

	if err := svc.ReplaceWebCertificate(context.Background(), 4, replaceTestCertPEM(t), []byte("key")); err != nil {
		t.Fatalf("ReplaceWebCertificate: %v", err)
	}
	if trust.beforeCalls != 1 || trust.replacesAtBefore != 0 {
		t.Errorf("BeforeReplace calls = %d with %d replaces done, want 1 call before the replace",
			trust.beforeCalls, trust.replacesAtBefore)
	}
	if trust.afterCalls != 1 || trust.replacesAtAfter != 1 {
		t.Errorf("AfterReplace calls = %d with %d replaces done, want 1 call after the replace",
			trust.afterCalls, trust.replacesAtAfter)
	}
	if trust.beforeProfile != 4 || trust.afterProfile != 4 {
		t.Errorf("profiles = %d/%d, want 4/4", trust.beforeProfile, trust.afterProfile)
	}
	if trust.beforeLeaf == nil || trust.beforeLeaf.Subject.CommonName != "bmc.example.test" || trust.afterLeaf != trust.beforeLeaf {
		t.Errorf("leaf = %v/%v, want the parsed bmc.example.test leaf at both stages", trust.beforeLeaf, trust.afterLeaf)
	}
	if trust.afterCfg == nil || trust.afterCfg.Address != "bmc.example.test" {
		t.Errorf("AfterReplace config = %+v, want the profile's", trust.afterCfg)
	}
	if !fake.closed {
		t.Error("backend manager was not closed")
	}
}

func TestService_ReplaceWebCertificate_TrustTransitionFailures(t *testing.T) {
	cause := errors.New("pin store down")
	tests := []struct {
		name         string
		beforeErr    error
		afterErr     error
		wantStage    string
		wantReplaces int
	}{
		{name: "before fails, BMC untouched", beforeErr: cause, wantStage: CertTrustStageBefore, wantReplaces: 0},
		{name: "after fails, reported", afterErr: cause, wantStage: CertTrustStageAfter, wantReplaces: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeCertManager{backend: CertBackendRedfish}
			trust := &fakeCertTrust{mgr: fake, beforeErr: tc.beforeErr, afterErr: tc.afterErr}
			svc := newTrustService(t, fake, trust)

			err := svc.ReplaceWebCertificate(context.Background(), 4, replaceTestCertPEM(t), []byte("key"))
			var got ErrCertTrustTransition
			if !errors.As(err, &got) || got.Stage != tc.wantStage || got.ProfileID != 4 || !errors.Is(err, cause) {
				t.Fatalf("err = %v, want ErrCertTrustTransition{Stage: %s, ProfileID: 4} wrapping the cause", err, tc.wantStage)
			}
			if fake.replaceCalls != tc.wantReplaces {
				t.Errorf("replaceCalls = %d, want %d", fake.replaceCalls, tc.wantReplaces)
			}
		})
	}
}

// A body that is not a PEM certificate is refused before the trust
// transition or the BMC sees it.
func TestService_ReplaceWebCertificate_InvalidCertificatePEM(t *testing.T) {
	for name, certPEM := range map[string][]byte{
		"not PEM":       []byte("cert"),
		"wrong type":    pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1}}),
		"bad DER bytes": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{1, 2, 3}}),
	} {
		t.Run(name, func(t *testing.T) {
			fake := &fakeCertManager{backend: CertBackendRedfish}
			trust := &fakeCertTrust{mgr: fake}
			svc := newTrustService(t, fake, trust)

			err := svc.ReplaceWebCertificate(context.Background(), 4, certPEM, []byte("key"))
			var want ErrInvalidCertificatePEM
			if !errors.As(err, &want) {
				t.Fatalf("err = %v, want ErrInvalidCertificatePEM", err)
			}
			if trust.beforeCalls != 0 || fake.replaceCalls != 0 {
				t.Errorf("before=%d replaces=%d, want 0/0", trust.beforeCalls, fake.replaceCalls)
			}
		})
	}
}

// certEndpoints runs one fake BMC per port and makes the Redfish certificate
// backend connect to the one that stands for the port it was given.
func certEndpoints(t *testing.T, ports ...int) map[int]*fakeCertBMC {
	t.Helper()
	endpoints := make(map[int]*fakeCertBMC, len(ports))
	for _, port := range ports {
		endpoints[port] = newFakeCertBMC(t)
		t.Cleanup(endpoints[port].close)
	}
	withTempRegistry(t, map[CertBackend]CertManagerFactory{
		CertBackendRedfish: func(cfg *Config, _ *slog.Logger) (ManagedCertificateManager, error) {
			endpoint, ok := endpoints[cfg.Port]
			if !ok {
				return nil, fmt.Errorf("no endpoint on port %d", cfg.Port)
			}
			real, dial := endpoint.cfg(), *cfg
			dial.Address, dial.Port, dial.TLS = real.Address, real.Port, real.TLS
			return newFastCertManager(t, &dial), nil
		},
	})
	return endpoints
}

// paths returns the paths of the requests the fake BMC got.
func (f *fakeCertBMC) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	paths := make([]string, 0, len(f.requests))
	for _, r := range f.requests {
		paths = append(paths, r.path)
	}
	return paths
}

// changingProfileStore returns first on the first read and later on every
// read after it, as when the profile is edited in between.
type changingProfileStore struct {
	first, later *Config
	reads        int
}

func (c *changingProfileStore) Get(context.Context, uint64) (*Config, error) {
	c.reads++
	if c.reads == 1 {
		return c.first, nil
	}
	return c.later, nil
}

// replaceThrough replaces the certificate of profile 4 of profiles through
// the public method and returns the trust hooks' record.
func replaceThrough(t *testing.T, profiles ProfileStore) (*fakeCertTrust, error) {
	t.Helper()
	trust := &fakeCertTrust{mgr: &fakeCertManager{}}
	svc, err := NewService(ServiceParams{Factory: &MockClientFactory{}, Profiles: profiles, CertTrust: trust})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return trust, svc.ReplaceWebCertificate(context.Background(), 4, replaceTestCertPEM(t), []byte(bmctest.GenerateTestKeyPEM(t)))
}

// certProfile is a profile of the given protocol and port that uses the
// Redfish certificate backend.
func certProfile(protocol Protocol, port int) *Config {
	cfg := baseCfg("192.0.2.10", port, nil)
	cfg.Protocol, cfg.Backend = protocol, CertBackendRedfish
	cfg.Certificate, cfg.Key = certBlockWithChallenge("dns-01")
	return cfg
}

// assertCertPort checks that only the endpoint of port got the certificate
// and that both hooks update the trust of that port.
func assertCertPort(t *testing.T, endpoints map[int]*fakeCertBMC, trust *fakeCertTrust, port int) {
	t.Helper()
	for p, endpoint := range endpoints {
		paths := endpoint.paths()
		if p == port {
			if !slices.Contains(paths, redfishCertReplaceActionPath) {
				t.Errorf("port %d got %v, want the certificate", p, paths)
			}
			continue
		}
		if len(paths) != 0 {
			t.Errorf("port %d got %v, want no request", p, paths)
		}
	}
	want := net.JoinHostPort("192.0.2.10", strconv.Itoa(port))
	for stage, cfg := range map[string]*Config{"before": trust.beforeCfg, "after": trust.afterCfg} {
		if cfg == nil {
			t.Errorf("the %s hook did not run", stage)
		} else if got := HTTPSEndpoint(cfg); got != want {
			t.Errorf("the %s hook updates %s, want %s", stage, got, want)
		}
	}
}

// The certificate goes to the port whose trust the hooks update. An IPMI
// profile on UDP 623 has its HTTPS service on 443, and the Redfish service on
// TCP 623 is another controller.
func TestService_ReplaceWebCertificate_GoesToTheTrustedPort(t *testing.T) {
	for _, tc := range []struct {
		protocol   Protocol
		port, want int
	}{
		{ProtocolIPMI, 623, 443},
		{ProtocolRedfish, 443, 443},
		{ProtocolRedfish, 623, 623},
		{ProtocolRedfish, 8443, 8443},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.protocol, tc.port), func(t *testing.T) {
			endpoints := certEndpoints(t, 443, 623, 8443)
			trust, err := replaceThrough(t, &mockProfileStore{configs: map[uint64]*Config{4: certProfile(tc.protocol, tc.port)}})
			if err != nil {
				t.Fatalf("ReplaceWebCertificate: %v", err)
			}
			assertCertPort(t, endpoints, trust, tc.want)
		})
	}
}

// The HTTPS port of an IPMI controller on a UDP port of its own is not
// known: no endpoint gets a request and no trust changes.
func TestService_WebCertificate_IPMIOnItsOwnPortRefused(t *testing.T) {
	for _, port := range []int{443, 8443} {
		endpoints := certEndpoints(t, 443, 623, 8443)
		profiles := &mockProfileStore{configs: map[uint64]*Config{4: certProfile(ProtocolIPMI, port)}}
		trust, err := replaceThrough(t, profiles)
		assertPortRefused(t, err)
		if trust.beforeCalls != 0 || trust.afterCalls != 0 {
			t.Errorf("port %d: hooks ran %d/%d times, want 0/0", port, trust.beforeCalls, trust.afterCalls)
		}
		svc, err := NewService(ServiceParams{Factory: &MockClientFactory{}, Profiles: profiles})
		if err != nil {
			t.Fatalf("NewService: %v", err)
		}
		_, err = svc.GetWebCertificate(context.Background(), 4)
		assertPortRefused(t, err)
		for p, endpoint := range endpoints {
			if paths := endpoint.paths(); len(paths) != 0 {
				t.Errorf("port %d got %v, want no request", p, paths)
			}
		}
	}
}

// The manager and both hooks work on one read of the profile, also when the
// profile moves to another port during the replacement.
func TestService_ReplaceWebCertificate_ProfileEditedMeanwhile(t *testing.T) {
	endpoints := certEndpoints(t, 443, 8443)
	profiles := &changingProfileStore{first: certProfile(ProtocolRedfish, 443), later: certProfile(ProtocolRedfish, 8443)}
	trust, err := replaceThrough(t, profiles)
	if err != nil {
		t.Fatalf("ReplaceWebCertificate: %v", err)
	}
	assertCertPort(t, endpoints, trust, 443)
}
