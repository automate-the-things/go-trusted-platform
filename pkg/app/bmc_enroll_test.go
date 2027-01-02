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

package app

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	baasservice "github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bmc"
	bmccredentials "github.com/jeremyhahn/go-trusted-platform/pkg/bmc/credentials"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/tenantbind"
	"github.com/jeremyhahn/go-trusted-platform/pkg/trust"
)

// ---------------------------------------------------------------------------
// Fakes
// ---------------------------------------------------------------------------

// fakeResolver implements trust.Resolver for testing.
type fakeResolver struct {
	tlsErr error
}

func (f *fakeResolver) TLSConfig(_ context.Context, _ trust.Class, _ string) (*tls.Config, error) {
	if f.tlsErr != nil {
		return nil, f.tlsErr
	}
	return &tls.Config{MinVersion: tls.VersionTLS12}, nil
}

func (f *fakeResolver) CAPool(_ context.Context, _ trust.Class, _ string) (*x509.CertPool, error) {
	return x509.NewCertPool(), nil
}

func (f *fakeResolver) CABundlePEM(_ context.Context, _ trust.Class) ([]byte, error) {
	return nil, nil
}

// compile-time check.
var _ trust.Resolver = (*fakeResolver)(nil)

// fakeCertFetcher implements the certFetcher interface.
type fakeCertFetcher struct {
	cert     *x509.Certificate
	fetchErr error
	closed   bool
}

func (f *fakeCertFetcher) GetWebCertificate(_ context.Context) (*x509.Certificate, error) {
	if f.fetchErr != nil {
		return nil, f.fetchErr
	}
	return f.cert, nil
}

func (f *fakeCertFetcher) Close() error {
	f.closed = true
	return nil
}

// fakeCredStore wraps bmc.MemoryStore so tests can inspect calls.
type fakeCredStore struct {
	inner    *bmc.MemoryStore
	getErr   error
	putErr   error
	getCalls int
}

func newFakeCredStore() *fakeCredStore {
	return &fakeCredStore{inner: bmc.NewMemoryStore()}
}

func (f *fakeCredStore) Get(ctx context.Context, name string) (*bmc.Credentials, error) {
	f.getCalls++
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.inner.Get(ctx, name)
}

func (f *fakeCredStore) Put(ctx context.Context, name string, creds *bmc.Credentials) error {
	if f.putErr != nil {
		return f.putErr
	}
	return f.inner.Put(ctx, name, creds)
}

func (f *fakeCredStore) Create(ctx context.Context, name string, creds *bmc.Credentials) error {
	if f.putErr != nil {
		return f.putErr
	}
	return f.inner.Create(ctx, name, creds)
}

func (f *fakeCredStore) Delete(ctx context.Context, name string) error {
	return f.inner.Delete(ctx, name)
}

func (f *fakeCredStore) List(ctx context.Context) ([]string, error) {
	return f.inner.List(ctx)
}

func (f *fakeCredStore) History(ctx context.Context, name string) ([]bmc.CredentialVersion, error) {
	return f.inner.History(ctx, name)
}

var _ bmc.CredentialStore = (*fakeCredStore)(nil)

// racingWait bounds how long a create that read "absent" waits for a
// second one. Serialized creates never bring a second one, so the first
// spends it once; without serialization the second arrives at once.
const racingWait = time.Second

// racingSecrets is a versioned in-memory secrets service shared by many
// QuicBaaSStores. Its GetSecret reads the record first. The first
// preliminary reads (the enrollments' own Get calls) return at once;
// after them an "absent" answer, which is Create's existence check, is
// held until a second check has the same answer or racingWait has
// passed. No create can write before the second one has checked, so
// creates that are not serialized both write.
type racingSecrets struct {
	mu          sync.Mutex
	versions    map[string][][]byte
	preliminary int
	reads       int
	absent      int
	second      chan struct{}
}

func newRacingSecrets(preliminary int) *racingSecrets {
	return &racingSecrets{versions: map[string][][]byte{}, preliminary: preliminary, second: make(chan struct{})}
}

func (f *racingSecrets) GetSecret(_ context.Context, req *baasservice.GetSecretRequest) (*baasservice.GetSecretResponse, error) {
	f.mu.Lock()
	f.reads++
	if v := f.versions[req.SecretID]; len(v) != 0 {
		defer f.mu.Unlock()
		return &baasservice.GetSecretResponse{
			SecretID: req.SecretID,
			Data:     append([]byte(nil), v[len(v)-1]...),
			Version:  uint64(len(v)),
		}, nil
	}
	hold := f.reads > f.preliminary
	if hold {
		f.absent++
		if f.absent == 2 {
			close(f.second)
		}
	}
	f.mu.Unlock()
	if hold {
		select {
		case <-f.second:
		case <-time.After(racingWait):
		}
	}
	return nil, status.Error(codes.NotFound, "secret not found")
}

// gatedCredStore holds the first Get answer until every enrollment sharing
// the gate has its own, so all of them go on to Create. Each enrollment has
// its own gatedCredStore.
type gatedCredStore struct {
	bmc.CredentialStore
	gate   *sync.WaitGroup
	passed sync.Once
}

func (g *gatedCredStore) Get(ctx context.Context, name string) (*bmc.Credentials, error) {
	creds, err := g.CredentialStore.Get(ctx, name)
	g.passed.Do(func() {
		g.gate.Done()
		g.gate.Wait()
	})
	return creds, err
}

// StoreSecret writes the next version over an existing path, as the
// real service does: it never refuses an existing secret.
func (f *racingSecrets) StoreSecret(_ context.Context, req *baasservice.StoreSecretRequest) (*baasservice.StoreSecretResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.versions[req.SecretID] = append(f.versions[req.SecretID], append([]byte(nil), req.Data...))
	return &baasservice.StoreSecretResponse{SecretID: req.SecretID, Version: uint64(len(f.versions[req.SecretID]))}, nil
}

func (f *racingSecrets) RotateSecret(_ context.Context, req *baasservice.RotateSecretRequest) (*baasservice.RotateSecretResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v := f.versions[req.SecretID]
	if len(v) == 0 {
		return nil, status.Error(codes.NotFound, "secret not found")
	}
	f.versions[req.SecretID] = append(v, append([]byte(nil), req.NewData...))
	return &baasservice.RotateSecretResponse{SecretID: req.SecretID, OldVersion: uint64(len(v)), NewVersion: uint64(len(v) + 1)}, nil
}

func (f *racingSecrets) DeleteSecret(_ context.Context, req *baasservice.DeleteSecretRequest) (*baasservice.DeleteSecretResponse, error) {
	return &baasservice.DeleteSecretResponse{SecretID: req.SecretID}, nil
}

func (f *racingSecrets) ListSecrets(_ context.Context, _ *baasservice.ListSecretsRequest) (*baasservice.ListSecretsResponse, error) {
	return &baasservice.ListSecretsResponse{}, nil
}

func (f *racingSecrets) ListSecretVersions(_ context.Context, req *baasservice.ListSecretVersionsRequest) (*baasservice.ListSecretVersionsResponse, error) {
	return &baasservice.ListSecretVersionsResponse{}, nil
}

func (f *racingSecrets) versionCount(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.versions[path])
}

// TestEnrollBMC_StoresProfileAccountInPlatformSecrets drives App.EnrollBMC
// with the profile's account over the embedded QuicBaaS service that
// App.Secrets returns, then reads the account back through a second
// QuicBaaSStore. A fake Redfish TLS server stands for the BMC.
func TestEnrollBMC_StoresProfileAccountInPlatformSecrets(t *testing.T) {
	ctx := context.Background()
	a := newStoresHarness(t)
	if a.Secrets() == nil {
		t.Fatal("the stores harness has no secrets service")
	}
	a.trustResolver = &fakeResolver{}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"@odata.id":"/redfish/v1","RedfishVersion":"1.6.0"}`))
	}))
	defer srv.Close()
	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}

	if err := a.saveDeviceForEnroll(ctx, &entities.Device{ID: 7}); err != nil {
		t.Fatalf("save device: %v", err)
	}
	cfg := &bmc.Config{
		Address:  host,
		Port:     port,
		Protocol: bmc.ProtocolRedfish,
		Username: enrollTestUser,
		Password: enrollTestPassword,
	}
	// The harness's DNS service refuses zone registration; DNS and DANE
	// are not under test here.
	off := false
	result, err := a.EnrollBMC(ctx, 3, cfg, &BMCEnrollOptions{DeviceID: 7, DNSRegister: &off, DANEPublish: &off})
	if err != nil {
		t.Fatalf("EnrollBMC: %v", err)
	}
	st := findStep(t, result, "credentials", true, "")
	if st.Detail != "stored" {
		t.Fatalf("credentials detail = %q, want %q", st.Detail, "stored")
	}
	assertNoPassword(t, result, err, enrollTestPassword)

	got, err := a.BMCCredentialStore().Get(ctx, bmc.CredentialName(host, port))
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	defer got.Destroy()
	if got.Username != enrollTestUser {
		t.Errorf("stored username = %q, want %q", got.Username, enrollTestUser)
	}
	if string(got.Password.Bytes()) != enrollTestPassword {
		t.Error("stored password is not the profile's")
	}
}

// TestBMCCredentialStore_UsesSystemTenant guards the keyspace of BMC accounts:
// an account written under a caller's tenant is stored in the system tenant,
// is read by a caller of no tenant, and is absent from the caller's tenant.
func TestBMCCredentialStore_UsesSystemTenant(t *testing.T) {
	const name = "bmc-system-tenant"
	tenantCtx := tenantbind.Tenant(context.Background(), "tenant-b")
	a := newStoresHarness(t)
	store := a.BMCCredentialStore()
	if store == nil {
		t.Fatal("the stores harness has no BMC credential store")
	}
	creds := bmc.NewCredentials(enrollTestUser, []byte(enrollTestPassword))
	if err := store.Put(tenantCtx, name, creds); err != nil {
		t.Fatalf("Put: %v", err)
	}
	got, err := store.Get(context.Background(), name)
	if err != nil {
		t.Fatalf("Get with no tenant bound: %v", err)
	}
	defer got.Destroy()
	if got.Username != enrollTestUser {
		t.Errorf("username = %q, want %q", got.Username, enrollTestUser)
	}
	names, err := store.List(tenantCtx)
	if err != nil || !slices.Contains(names, name) {
		t.Errorf("List = %v, %v; want %q in it", names, err, name)
	}
	if versions, err := store.History(tenantCtx, name); err != nil || len(versions) == 0 {
		t.Errorf("History = %v, %v; want a version", versions, err)
	}
	direct, err := bmccredentials.NewQuicBaaSStore(a.Secrets())
	if err != nil {
		t.Fatal(err)
	}
	if leaked, err := direct.Get(tenantCtx, name); err == nil {
		leaked.Destroy()
		t.Error("the account is in the caller's tenant, want the system tenant only")
	}
	if err := store.Delete(tenantCtx, name); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if left, err := store.Get(context.Background(), name); err == nil {
		left.Destroy()
		t.Error("the account is still read after Delete")
	}
}

// TestEnrollBMC_AccountPerController enrolls controllers that share an
// address on different ports, over IPv4, IPv6 and a host name. The platform's
// secrets service keeps one account for each, under bmc.CredentialName.
func TestEnrollBMC_AccountPerController(t *testing.T) {
	ctx := context.Background()
	a := newStoresHarness(t)
	a.trustResolver = &fakeResolver{}

	off := false
	var names []string
	for i, address := range []string{"192.0.2.10", "bmc.example.test", "2001:db8::10"} {
		for j, port := range []int{443, 8443, 8444} {
			deviceID := uint64(10*(i+1) + j)
			if err := a.saveDeviceForEnroll(ctx, &entities.Device{ID: deviceID}); err != nil {
				t.Fatalf("save device: %v", err)
			}
			name := bmc.CredentialName(address, port)
			names = append(names, name)
			cfg := &bmc.Config{
				Address:  address,
				Port:     port,
				Protocol: bmc.ProtocolRedfish,
				Username: "admin@" + name,
				Password: enrollTestPassword,
			}
			result, err := a.EnrollBMC(ctx, 3, cfg, &BMCEnrollOptions{DeviceID: deviceID, DNSRegister: &off, DANEPublish: &off})
			if err != nil {
				t.Fatalf("EnrollBMC(%s, %d): %v", address, port, err)
			}
			if st := findStep(t, result, "credentials", true, ""); st.Detail != "stored" {
				t.Errorf("EnrollBMC(%s, %d): credentials detail = %q, want %q", address, port, st.Detail, "stored")
			}
		}
	}

	store := a.BMCCredentialStore()
	for _, name := range names {
		creds, err := store.Get(ctx, name)
		if err != nil {
			t.Errorf("Get(%q): %v", name, err)
			continue
		}
		if want := "admin@" + name; creds.Username != want {
			t.Errorf("Get(%q) = the account of %q, want %q", name, creds.Username, want)
		}
		creds.Destroy()
	}
}

// TestBMCCredentialStore_PlatformSecretsAbsence: the embedded secrets service's own answers for a missing record count
// as absence for Get, Create and the rotate that Put tries first.
func TestBMCCredentialStore_PlatformSecretsAbsence(t *testing.T) {
	ctx := tenantbind.System(context.Background())
	a := newStoresHarness(t)
	store, err := bmccredentials.NewQuicBaaSStore(a.Secrets())
	if err != nil {
		t.Fatal(err)
	}
	var missing bmc.ErrCredentialsNotFound
	if _, err := store.Get(ctx, "absent"); !errors.As(err, &missing) {
		t.Fatalf("Get of a missing record = %v, want ErrCredentialsNotFound", err)
	}
	if err := store.Create(ctx, "created", bmc.NewCredentialsFromStrings("operator", "pw-0")); err != nil {
		t.Fatalf("Create of a missing record: %v", err)
	}
	// The first Put stores the first version, the second one rotates it.
	for _, pw := range []string{"pw-1", "pw-2"} {
		if err := store.Put(ctx, "put", bmc.NewCredentialsFromStrings("operator", pw)); err != nil {
			t.Fatalf("Put %s: %v", pw, err)
		}
		got, err := store.Get(ctx, "put")
		if err != nil {
			t.Fatalf("read back %s: %v", pw, err)
		}
		if string(got.Password.Bytes()) != pw {
			t.Errorf("stored password is not %s", pw)
		}
		got.Destroy()
	}
}

// TestRunEnrollCore_ConcurrentEnrollmentsStoreOneAccount: many
// enrollments of one BMC, each with its own account and its own
// QuicBaaSStore over one shared service. Exactly one reports "stored",
// the others "already stored", and the stored account is the winner's.
func TestRunEnrollCore_ConcurrentEnrollmentsStoreOneAccount(t *testing.T) {
	const n = 8
	svc := newRacingSecrets(n)
	details := make([]string, n)
	errs := make([]error, n)
	var wg, gate sync.WaitGroup
	gate.Add(n)
	for i := 0; i < n; i++ {
		store, err := bmccredentials.NewQuicBaaSStore(svc)
		if err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			core := minimalCore(t)
			core.credStore = &gatedCredStore{CredentialStore: store, gate: &gate}
			user, pw := fmt.Sprintf("operator-%d", i), fmt.Sprintf("pw-%d", i)
			core.initialCreds = func() *bmc.Credentials {
				return bmc.NewCredentialsFromStrings(user, pw)
			}
			result, err := runDefault(context.Background(), core)
			if err != nil {
				errs[i] = err
				return
			}
			for _, st := range result.Steps {
				if st.Name == "credentials" {
					details[i] = st.Detail
				}
			}
		}(i)
	}
	wg.Wait()

	winner := -1
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("enrollment %d: %v", i, errs[i])
		}
		switch details[i] {
		case "stored":
			if winner >= 0 {
				t.Errorf("enrollments %d and %d both report stored", winner, i)
			}
			winner = i
		case "already stored":
		default:
			t.Errorf("enrollment %d: credentials detail = %q", i, details[i])
		}
	}
	if winner < 0 {
		t.Fatal("no enrollment reports stored")
	}
	reader, err := bmccredentials.NewQuicBaaSStore(svc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reader.Get(context.Background(), enrollTestHost)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	defer got.Destroy()
	if want := fmt.Sprintf("operator-%d", winner); got.Username != want {
		t.Errorf("stored username = %q, want the winner's %q", got.Username, want)
	}
	if string(got.Password.Bytes()) != fmt.Sprintf("pw-%d", winner) {
		t.Error("stored password is not the winner's")
	}
	if c := svc.versionCount(bmc.CredentialPath(enrollTestHost)); c != 1 {
		t.Errorf("service holds %d versions, want 1", c)
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// testCert builds a minimal self-signed certificate suitable for tests.
// It re-uses testIssuedCertificate from bmc_cert_test.go.

// minimalCore returns an enrollCore with only the mandatory fields wired.
// The certFetcher, certIssuer, pinUpdater, dnsRegister, and danePublish fields
// are intentionally left nil so callers can selectively enable them.
func minimalCore(t *testing.T) *enrollCore {
	t.Helper()
	dev := &entities.Device{ID: 1, State: entities.DeviceStateActivated}
	return &enrollCore{
		resolver: &fakeResolver{},
		credName: enrollTestHost,
		deviceLoader: func(_ context.Context, id uint64) (*entities.Device, error) {
			return dev, nil
		},
		deviceSaver: func(_ context.Context, _ *entities.Device) error {
			return nil
		},
	}
}

// runDefault calls runEnrollCore with all-disabled flags and a minimal core.
func runDefault(ctx context.Context, core *enrollCore) (*BMCEnrollResult, error) {
	return runEnrollCore(ctx, 1, "198.18.6.102", "198.18.6.102:443", "internal.", enrollmentFlags{}, core)
}

// ---------------------------------------------------------------------------
// TestRunEnrollCore
// ---------------------------------------------------------------------------

func TestRunEnrollCore_StepTrust_Success(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(result.Steps) == 0 {
		t.Fatal("expected steps to be populated")
	}
	step := result.Steps[0]
	if step.Name != "trust" {
		t.Errorf("Steps[0].Name = %q, want %q", step.Name, "trust")
	}
	if !step.OK {
		t.Errorf("Steps[0].OK = false, want true")
	}
}

func TestRunEnrollCore_StepTrust_Failure(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	wantErr := errors.New("resolver unavailable")
	core.resolver = &fakeResolver{tlsErr: wantErr}

	result, err := runDefault(ctx, core)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	if len(result.Steps) == 0 {
		t.Fatal("expected steps to be populated on failure")
	}
	step := result.Steps[0]
	if step.Name != "trust" || step.OK {
		t.Errorf("step = {%q, %v}, want {\"trust\", false}", step.Name, step.OK)
	}
}

func TestRunEnrollCore_StepFactoryCert_Skipped(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	// No certFetcher → factory-cert step should be skipped with OK=true.

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "factory-cert", true, "skipped")
}

func TestRunEnrollCore_StepFactoryCert_Success(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	factoryCert := testIssuedCertificate()
	fetcher := &fakeCertFetcher{cert: factoryCert}
	core.certFetcher = fetcher

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "factory-cert", true, "captured")
	if !fetcher.closed {
		t.Error("factory-cert fetcher was not closed after the capture")
	}
	// PinSPKISHA256 should be set from the factory cert.
	if result.PinSPKISHA256 == "" {
		t.Error("PinSPKISHA256 should be set after factory-cert capture")
	}
	if len(result.FactoryCertPEM) == 0 {
		t.Error("FactoryCertPEM should be populated")
	}
}

func TestRunEnrollCore_StepFactoryCert_Failure(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	wantErr := errors.New("TLS dial failed")
	core.certFetcher = &fakeCertFetcher{fetchErr: wantErr}

	result, err := runDefault(ctx, core)
	if err == nil {
		t.Fatal("expected error, got nil")
	}
	var enrollErr ErrBMCEnrollFactoryCert
	if !errors.As(err, &enrollErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollFactoryCert", err)
	}
	findStep(t, result, "factory-cert", false, "")
}

func TestRunEnrollCore_StepCredentials_Skipped(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	// No credStore → credentials step should be skipped.

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "credentials", true, "skipped")
}

func TestRunEnrollCore_StepCredentials_Success(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	core.credStore = newFakeCredStore()

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "credentials", true, "")
}

func TestRunEnrollCore_StepCredentials_GetError(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	// A credStore.Get error other than not-found means the store cannot be
	// read: the step fails and the ceremony stops.
	cs := newFakeCredStore()
	cs.getErr = errors.New("internal storage error")
	core.credStore = cs

	result, err := runDefault(ctx, core)
	if err == nil {
		t.Fatal("expected an error when the credential store cannot be read, got nil")
	}
	var credErr ErrBMCEnrollCredStore
	if !errors.As(err, &credErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollCredStore", err)
	}
	findStep(t, result, "credentials", false, "")
	// The step must have reached the store, or the error path went untested.
	if cs.getCalls != 1 {
		t.Errorf("credStore.Get calls = %d, want 1", cs.getCalls)
	}
}

const (
	enrollTestHost     = "198.18.6.102"
	enrollTestUser     = "operator"
	enrollTestPassword = "profile-Secret-7781"
)

// profileCreds returns an initialCreds function for the test profile
// account.
func profileCreds() func() *bmc.Credentials {
	return func() *bmc.Credentials {
		return bmc.NewCredentialsFromStrings(enrollTestUser, enrollTestPassword)
	}
}

// assertNoPassword fails when a step detail or err holds the password.
func assertNoPassword(t *testing.T, result *BMCEnrollResult, err error, password string) {
	t.Helper()
	if result != nil {
		for _, st := range result.Steps {
			if strings.Contains(st.Detail, password) {
				t.Errorf("step %q detail holds the password: %q", st.Name, st.Detail)
			}
		}
	}
	if err != nil && strings.Contains(err.Error(), password) {
		t.Errorf("error holds the password: %v", err)
	}
}

// assertStored fails unless the store holds user and password under name.
func assertStored(t *testing.T, cs *fakeCredStore, name, user, password string) {
	t.Helper()
	got, err := cs.inner.Get(context.Background(), name)
	if err != nil {
		t.Fatalf("store Get(%q): %v", name, err)
	}
	defer got.Destroy()
	if got.Username != user {
		t.Errorf("stored username = %q, want %q", got.Username, user)
	}
	if string(got.Password.Bytes()) != password {
		t.Errorf("stored password differs from the one expected")
	}
}

// assertLaterStepsNotRun fails when a step after credentials is recorded.
func assertLaterStepsNotRun(t *testing.T, result *BMCEnrollResult) {
	t.Helper()
	for _, st := range result.Steps {
		switch st.Name {
		case "replace-certificate", "dns-register", "dane-publish", "device-stamp":
			t.Errorf("step %q ran after the credentials step failed", st.Name)
		}
	}
}

func TestRunEnrollCore_CredentialsStored(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	cs := newFakeCredStore()
	core.credStore = cs
	core.initialCreds = profileCreds()

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	st := findStep(t, result, "credentials", true, "")
	if st.Detail != "stored" {
		t.Errorf("credentials detail = %q, want %q", st.Detail, "stored")
	}
	assertStored(t, cs, enrollTestHost, enrollTestUser, enrollTestPassword)
	assertNoPassword(t, result, err, enrollTestPassword)
}

func TestRunEnrollCore_CredentialsAlreadyStored(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	cs := newFakeCredStore()
	const seededPassword = "seeded-Other-4410"
	if err := cs.inner.Put(ctx, enrollTestHost, bmc.NewCredentialsFromStrings("admin", seededPassword)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	core.credStore = cs
	called := 0
	core.initialCreds = func() *bmc.Credentials {
		called++
		return bmc.NewCredentialsFromStrings(enrollTestUser, enrollTestPassword)
	}

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	st := findStep(t, result, "credentials", true, "")
	if st.Detail != "already stored" {
		t.Errorf("credentials detail = %q, want %q", st.Detail, "already stored")
	}
	if called != 0 {
		t.Errorf("initialCreds called %d times for an already stored record, want 0", called)
	}
	assertStored(t, cs, enrollTestHost, "admin", seededPassword)
	assertNoPassword(t, result, err, enrollTestPassword)
	assertNoPassword(t, result, err, seededPassword)
}

func TestRunEnrollCore_CredentialsNoPasswordSkips(t *testing.T) {
	ctx := context.Background()
	cases := map[string]func() *bmc.Credentials{
		"nil function": nil,
		"nil result":   func() *bmc.Credentials { return nil },
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			core := minimalCore(t)
			cs := newFakeCredStore()
			core.credStore = cs
			core.initialCreds = fn

			result, err := runDefault(ctx, core)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			st := findStep(t, result, "credentials", true, "")
			if st.Detail != "skipped (no password on the profile)" {
				t.Errorf("credentials detail = %q, want %q", st.Detail, "skipped (no password on the profile)")
			}
			names, listErr := cs.inner.List(ctx)
			if listErr != nil {
				t.Fatalf("List: %v", listErr)
			}
			if len(names) != 0 {
				t.Errorf("store holds %v, want nothing stored", names)
			}
		})
	}
}

// The store's own text reaches neither the step detail nor the error a client
// reads; the operator finds it in the log and code finds it in the chain.
func TestRunEnrollCore_CredentialsStoreErrorTextIsNotExposed(t *testing.T) {
	const storeText = "dial secrets-backend.internal.test: refused"
	storeErr := errors.New(storeText)
	for name, fail := range map[string]func(*fakeCredStore){
		"read":  func(cs *fakeCredStore) { cs.getErr = storeErr },
		"write": func(cs *fakeCredStore) { cs.putErr = storeErr },
	} {
		t.Run(name, func(t *testing.T) {
			var logged bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			core := minimalCore(t)
			cs := newFakeCredStore()
			fail(cs)
			core.credStore = cs
			core.initialCreds = profileCreds()

			result, err := runDefault(context.Background(), core)
			if !errors.Is(err, storeErr) {
				t.Fatalf("err = %v, want it to wrap the store's error", err)
			}
			if strings.Contains(err.Error(), storeText) {
				t.Errorf("error holds the store's text: %q", err.Error())
			}
			if st := findStep(t, result, "credentials", false, ""); strings.Contains(st.Detail, storeText) {
				t.Errorf("step detail holds the store's text: %q", st.Detail)
			}
			if !strings.Contains(logged.String(), storeText) {
				t.Errorf("log lacks the store's error: %q", logged.String())
			}
			assertNoPassword(t, nil, errors.New(logged.String()), enrollTestPassword)
		})
	}
}

// A profile with a password but no user name stores nothing: such a record
// would fail every later lookup.
func TestRunEnrollCore_CredentialsNoUserNameSkips(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	cs := newFakeCredStore()
	core.credStore = cs
	core.initialCreds = func() *bmc.Credentials {
		return bmc.NewCredentialsFromStrings("", enrollTestPassword)
	}

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	st := findStep(t, result, "credentials", true, "")
	if want := "skipped (no user name on the profile)"; st.Detail != want {
		t.Errorf("credentials detail = %q, want %q", st.Detail, want)
	}
	names, err := cs.inner.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(names) != 0 {
		t.Errorf("store holds %v, want nothing stored", names)
	}
}

// fixedCredStore is a CredentialStore whose Get always answers creds.
type fixedCredStore struct {
	bmc.MemoryStore
	creds *bmc.Credentials
}

func (f *fixedCredStore) Get(context.Context, string) (*bmc.Credentials, error) {
	return f.creds, nil
}

// A stored record that lacks a part of the account is reported as a failed
// step, not as an account that is already stored.
func TestRunEnrollCore_CredentialsIncompleteRecordFails(t *testing.T) {
	for name, creds := range map[string]*bmc.Credentials{
		"no record":      nil,
		"no password":    {Username: enrollTestUser},
		"empty password": bmc.NewCredentialsFromStrings(enrollTestUser, ""),
		"no user name":   bmc.NewCredentialsFromStrings("", enrollTestPassword),
	} {
		t.Run(name, func(t *testing.T) {
			core := minimalCore(t)
			core.credStore = &fixedCredStore{creds: creds}
			core.initialCreds = profileCreds()

			result, err := runDefault(context.Background(), core)
			var credErr ErrBMCEnrollCredStore
			if !errors.As(err, &credErr) {
				t.Fatalf("err = %v (%T), want ErrBMCEnrollCredStore", err, err)
			}
			if !errors.Is(err, errStoredAccountIncomplete{}) {
				t.Errorf("err = %v, want it to wrap errStoredAccountIncomplete", err)
			}
			findStep(t, result, "credentials", false, "")
			assertLaterStepsNotRun(t, result)
			assertNoPassword(t, result, err, enrollTestPassword)
		})
	}
}

func TestRunEnrollCore_CredentialsStoreGetErrorFails(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	cs := newFakeCredStore()
	storeErr := errors.New("secrets backend unreachable")
	cs.getErr = storeErr
	core.credStore = cs
	core.initialCreds = profileCreds()

	result, err := runDefault(ctx, core)
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	var credErr ErrBMCEnrollCredStore
	if !errors.As(err, &credErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollCredStore", err)
	}
	if !errors.Is(err, storeErr) {
		t.Errorf("err = %v, want it to wrap the store's error", err)
	}
	findStep(t, result, "credentials", false, "")
	assertLaterStepsNotRun(t, result)
	assertNoPassword(t, result, err, enrollTestPassword)
}

func TestRunEnrollCore_CredentialsStorePutErrorFails(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	cs := newFakeCredStore()
	storeErr := errors.New("secrets backend refused the write")
	cs.putErr = storeErr
	core.credStore = cs
	core.initialCreds = profileCreds()

	result, err := runDefault(ctx, core)
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
	var credErr ErrBMCEnrollCredStore
	if !errors.As(err, &credErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollCredStore", err)
	}
	if !errors.Is(err, storeErr) {
		t.Errorf("err = %v, want it to wrap the store's error", err)
	}
	findStep(t, result, "credentials", false, "")
	assertLaterStepsNotRun(t, result)
	assertNoPassword(t, result, err, enrollTestPassword)
}

func TestRunEnrollCore_StepReplaceCertificate_Skipped_Flag(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	// ReplaceCertificate=false → cert issuer is not called even if wired.
	called := false
	core.certIssuer = func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
		called = true
		return nil, nil, nil, nil
	}
	flags := enrollmentFlags{ReplaceCertificate: false}

	result, err := runEnrollCore(ctx, 1, "host", "host:443", "", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if called {
		t.Error("certIssuer should not be called when ReplaceCertificate is false")
	}
	findStep(t, result, "replace-certificate", true, "skipped")
}

func TestRunEnrollCore_StepReplaceCertificate_Skipped_NoIssuer(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	// certIssuer=nil + flag=true → skipped because no issuer.
	flags := enrollmentFlags{ReplaceCertificate: true}

	result, err := runEnrollCore(ctx, 1, "host", "host:443", "", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "replace-certificate", true, "skipped")
}

func TestRunEnrollCore_StepReplaceCertificate_Success(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	newCert := testIssuedCertificate()
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw})
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw})
	core.certIssuer = func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
		return newCert, leafPEM, caPEM, nil
	}
	flags := enrollmentFlags{ReplaceCertificate: true}

	result, err := runEnrollCore(ctx, 1, "host", "host:443", "", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "replace-certificate", true, "")
	if result.PinSPKISHA256 != certSPKISHA256(newCert) {
		t.Errorf("PinSPKISHA256 = %q, want SPKI of new cert", result.PinSPKISHA256)
	}
	if len(result.NewCertPEM) == 0 {
		t.Error("NewCertPEM should be populated after cert replacement")
	}
}

func TestRunEnrollCore_StepReplaceCertificate_IssuerError(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	wantErr := errors.New("CA unavailable")
	core.certIssuer = func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
		return nil, nil, nil, wantErr
	}
	flags := enrollmentFlags{ReplaceCertificate: true}

	_, err := runEnrollCore(ctx, 1, "host", "host:443", "", flags, core)
	if err == nil {
		t.Fatal("expected error from certIssuer")
	}
	var enrollErr ErrBMCEnrollFactoryCert
	if !errors.As(err, &enrollErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollFactoryCert", err)
	}
}

func TestRunEnrollCore_StepReplaceCertificate_PinUpdater_NonFatal(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	newCert := testIssuedCertificate()
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw})
	core.certIssuer = func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
		return newCert, leafPEM, nil, nil
	}
	core.pinUpdater = func(_ context.Context, _ string, _ int, _, _ string) error {
		return errors.New("pin store write failed")
	}
	flags := enrollmentFlags{ReplaceCertificate: true}

	// Pin update error must be non-fatal.
	result, err := runEnrollCore(ctx, 1, "host", "host:443", "", flags, core)
	if err != nil {
		t.Fatalf("pin update error should be non-fatal, got: %v", err)
	}
	step := findStep(t, result, "replace-certificate", true, "")
	if step.Detail == "" {
		t.Error("replace-certificate detail should describe the non-fatal pin failure")
	}
}

func TestRunEnrollCore_StepDNSRegister_Skipped_Flag(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)

	result, err := runDefault(ctx, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "dns-register", true, "skipped")
}

func TestRunEnrollCore_StepDNSRegister_NoZone_Fatal(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	core.dnsRegister = func(_ context.Context, _, _, _ string) (string, error) {
		return "node-01-bmc.internal.", nil
	}
	flags := enrollmentFlags{DNSRegister: true}

	// No internalZone supplied → must fail with ErrBMCEnrollNoInternalZone.
	_, err := runEnrollCore(ctx, 1, "host", "host:443", "" /* empty zone */, flags, core)
	if err == nil {
		t.Fatal("expected error when zone is empty")
	}
	var zoneErr ErrBMCEnrollNoInternalZone
	if !errors.As(err, &zoneErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollNoInternalZone", err)
	}
}

func TestRunEnrollCore_StepDNSRegister_Success(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	const wantDNS = "node-01-bmc.internal."
	core.dnsRegister = func(_ context.Context, _, _, _ string) (string, error) {
		return wantDNS, nil
	}
	flags := enrollmentFlags{DNSRegister: true}

	result, err := runEnrollCore(ctx, 1, "host", "host:443", "internal.", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "dns-register", true, "A record")
	if result.DNSName != wantDNS {
		t.Errorf("DNSName = %q, want %q", result.DNSName, wantDNS)
	}
}

func TestRunEnrollCore_StepDNSRegister_Error(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	core.dnsRegister = func(_ context.Context, _, _, _ string) (string, error) {
		return "", errors.New("DNS write failed")
	}
	flags := enrollmentFlags{DNSRegister: true}

	_, err := runEnrollCore(ctx, 1, "host", "host:443", "internal.", flags, core)
	if err == nil {
		t.Fatal("expected error from dnsRegister")
	}
	// Error wraps as ErrBMCEnrollCredStore (dns-register uses same typed wrapper).
	var credErr ErrBMCEnrollCredStore
	if !errors.As(err, &credErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollCredStore", err)
	}
}

func TestRunEnrollCore_StepDANEPublish_Skipped_NoPlatformCert(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	core.danePublish = func(_ context.Context, _, _ *x509.Certificate, _ string, _ uint16, _ string) error {
		return &MessageError{Msg: "should not be called"}
	}
	// DANEPublish=true but no new cert → step skipped.
	flags := enrollmentFlags{DANEPublish: true}

	result, err := runEnrollCore(ctx, 1, "host", "host:443", "internal.", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "dane-publish", true, "skipped")
}

func TestRunEnrollCore_StepDANEPublish_Success(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	newCert := testIssuedCertificate()
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw})

	daneCalled := false
	core.certIssuer = func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
		return newCert, leafPEM, nil, nil
	}
	core.danePublish = func(_ context.Context, _, _ *x509.Certificate, _ string, _ uint16, _ string) error {
		daneCalled = true
		return nil
	}
	flags := enrollmentFlags{ReplaceCertificate: true, DANEPublish: true}

	result, err := runEnrollCore(ctx, 1, "host", "host:443", "internal.", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !daneCalled {
		t.Error("danePublish should have been called")
	}
	findStep(t, result, "dane-publish", true, "TLSA")
}

func TestRunEnrollCore_StepDANEPublish_NonFatal(t *testing.T) {
	ctx := context.Background()
	core := minimalCore(t)
	newCert := testIssuedCertificate()
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw})
	core.certIssuer = func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
		return newCert, leafPEM, nil, nil
	}
	core.danePublish = func(_ context.Context, _, _ *x509.Certificate, _ string, _ uint16, _ string) error {
		return errors.New("DNS write error")
	}
	flags := enrollmentFlags{ReplaceCertificate: true, DANEPublish: true}

	// DANE errors are non-fatal per spec.
	result, err := runEnrollCore(ctx, 1, "host", "host:443", "internal.", flags, core)
	if err != nil {
		t.Fatalf("DANE error should be non-fatal, got: %v", err)
	}
	// The DANE step should be OK=false but the ceremony continues.
	s := findStep(t, result, "dane-publish", false, "")
	if s.OK {
		t.Error("dane-publish step OK should be false when publish fails")
	}
}

func TestRunEnrollCore_StepDeviceStamp_Success(t *testing.T) {
	ctx := context.Background()
	dev := &entities.Device{ID: 42, State: entities.DeviceStateActivated}
	var savedDev *entities.Device
	core := &enrollCore{
		resolver: &fakeResolver{},
		deviceLoader: func(_ context.Context, _ uint64) (*entities.Device, error) {
			return dev, nil
		},
		deviceSaver: func(_ context.Context, d *entities.Device) error {
			savedDev = d
			return nil
		},
	}

	result, err := runEnrollCore(ctx, 42, "host", "host:443", "internal.", enrollmentFlags{}, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	findStep(t, result, "device-stamp", true, "")
	if savedDev == nil {
		t.Fatal("deviceSaver was not called")
	}
	if savedDev.BMCEnrollment == nil {
		t.Fatal("BMCEnrollment should be set on saved device")
	}
	if savedDev.BMCEnrollment.EnrolledAt.IsZero() {
		t.Error("EnrolledAt should be set")
	}
}

func TestRunEnrollCore_StepDeviceStamp_LoadError(t *testing.T) {
	ctx := context.Background()
	wantErr := errors.New("not found")
	core := &enrollCore{
		resolver: &fakeResolver{},
		deviceLoader: func(_ context.Context, _ uint64) (*entities.Device, error) {
			return nil, wantErr
		},
		deviceSaver: func(_ context.Context, _ *entities.Device) error {
			return nil
		},
	}

	_, err := runEnrollCore(ctx, 1, "host", "host:443", "", enrollmentFlags{}, core)
	if err == nil {
		t.Fatal("expected error")
	}
	var stampErr ErrBMCEnrollDeviceLoad
	if !errors.As(err, &stampErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollDeviceLoad", err)
	}
}

func TestRunEnrollCore_StepDeviceStamp_SaveError(t *testing.T) {
	ctx := context.Background()
	dev := &entities.Device{ID: 1}
	wantErr := errors.New("save failed")
	core := &enrollCore{
		resolver: &fakeResolver{},
		deviceLoader: func(_ context.Context, _ uint64) (*entities.Device, error) {
			return dev, nil
		},
		deviceSaver: func(_ context.Context, _ *entities.Device) error {
			return wantErr
		},
	}

	_, err := runEnrollCore(ctx, 1, "host", "host:443", "", enrollmentFlags{}, core)
	if err == nil {
		t.Fatal("expected error")
	}
	var stampErr ErrBMCEnrollDeviceSave
	if !errors.As(err, &stampErr) {
		t.Errorf("err type = %T, want ErrBMCEnrollDeviceSave", err)
	}
}

func TestRunEnrollCore_FullCeremony_HappyPath(t *testing.T) {
	ctx := context.Background()
	factoryCert := testIssuedCertificate()
	newCert := testIssuedCertificate()
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw})

	var pinHost string
	var dnsRegistered string
	var daneCalled bool
	dev := &entities.Device{ID: 7, State: entities.DeviceStateActivated}

	core := &enrollCore{
		resolver:    &fakeResolver{},
		certFetcher: &fakeCertFetcher{cert: factoryCert},
		credStore:   newFakeCredStore(),
		credName:    "node-01",
		certIssuer: func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
			return newCert, leafPEM, nil, nil
		},
		pinUpdater: func(_ context.Context, host string, _ int, _, _ string) error {
			pinHost = host
			return nil
		},
		dnsRegister: func(_ context.Context, hostname, _, _ string) (string, error) {
			dnsRegistered = hostname + "-bmc.internal."
			return dnsRegistered, nil
		},
		danePublish: func(_ context.Context, _, _ *x509.Certificate, _ string, _ uint16, _ string) error {
			daneCalled = true
			return nil
		},
		deviceLoader: func(_ context.Context, _ uint64) (*entities.Device, error) {
			return dev, nil
		},
		deviceSaver: func(_ context.Context, _ *entities.Device) error {
			return nil
		},
	}

	flags := enrollmentFlags{
		ReplaceCertificate: true,
		DNSRegister:        true,
		DANEPublish:        true,
	}

	result, err := runEnrollCore(ctx, 7, "node-01", "node-01:443", "internal.", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Verify all 7 steps ran.
	wantSteps := []string{
		"trust", "factory-cert", "credentials", "replace-certificate",
		"dns-register", "dane-publish", "device-stamp",
	}
	if len(result.Steps) != len(wantSteps) {
		t.Errorf("len(Steps) = %d, want %d", len(result.Steps), len(wantSteps))
	}
	for i, name := range wantSteps {
		if i >= len(result.Steps) {
			break
		}
		if result.Steps[i].Name != name {
			t.Errorf("Steps[%d].Name = %q, want %q", i, result.Steps[i].Name, name)
		}
		if !result.Steps[i].OK {
			t.Errorf("Steps[%d].OK = false, want true", i)
		}
	}

	// Verify side-effects.
	if pinHost != "node-01" {
		t.Errorf("pinUpdater host = %q, want %q", pinHost, "node-01")
	}
	if dnsRegistered == "" {
		t.Error("dnsRegister was not called")
	}
	if !daneCalled {
		t.Error("danePublish was not called")
	}
	if result.PinSPKISHA256 != certSPKISHA256(newCert) {
		t.Errorf("PinSPKISHA256 = %q, want new cert SPKI", result.PinSPKISHA256)
	}
}

// ---------------------------------------------------------------------------
// TestEffectiveEnrollmentOpts
// ---------------------------------------------------------------------------

func TestEffectiveEnrollmentOpts_Defaults(t *testing.T) {
	cfg := &bmc.Config{Address: "host"}
	flags := effectiveEnrollmentOpts(cfg, nil)

	def := bmc.DefaultEnrollmentConfig()
	if flags.ReplaceCertificate != def.ReplaceCertificate {
		t.Errorf("ReplaceCertificate = %v, want %v", flags.ReplaceCertificate, def.ReplaceCertificate)
	}
	if flags.DNSRegister != def.DNSRegister {
		t.Errorf("DNSRegister = %v, want %v", flags.DNSRegister, def.DNSRegister)
	}
	if flags.DANEPublish != def.DANEPublish {
		t.Errorf("DANEPublish = %v, want %v", flags.DANEPublish, def.DANEPublish)
	}
}

func TestEffectiveEnrollmentOpts_Override(t *testing.T) {
	cfg := &bmc.Config{Address: "host"}
	f := false
	opts := &BMCEnrollOptions{
		ReplaceCertificate: &f,
		DNSRegister:        &f,
	}
	flags := effectiveEnrollmentOpts(cfg, opts)
	if flags.ReplaceCertificate {
		t.Error("ReplaceCertificate should be overridden to false")
	}
	if flags.DNSRegister {
		t.Error("DNSRegister should be overridden to false")
	}
}

// ---------------------------------------------------------------------------
// TestCertSPKISHA256 / TestCertDERSHA256
// ---------------------------------------------------------------------------

func TestCertSPKISHA256_Deterministic(t *testing.T) {
	cert := testIssuedCertificate()
	pin1 := certSPKISHA256(cert)
	pin2 := certSPKISHA256(cert)
	if pin1 != pin2 {
		t.Errorf("certSPKISHA256 non-deterministic: %q != %q", pin1, pin2)
	}
	if len(pin1) != 64 {
		t.Errorf("SPKI SHA-256 hex len = %d, want 64", len(pin1))
	}
}

func TestCertDERSHA256_DifferentFromSPKI(t *testing.T) {
	cert := testIssuedCertificate()
	spki := certSPKISHA256(cert)
	full := bmc.CertDERSHA256Hex(cert)
	if spki == full {
		t.Error("SPKI pin should differ from full DER fingerprint (rarely equal)")
	}
}

// ---------------------------------------------------------------------------
// TestParsePEMCert
// ---------------------------------------------------------------------------

func TestParsePEMCert_Valid(t *testing.T) {
	cert := testIssuedCertificate()
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	parsed, err := parsePEMCert(pemData)
	if err != nil {
		t.Fatalf("parsePEMCert: %v", err)
	}
	if parsed.SerialNumber.Cmp(cert.SerialNumber) != 0 {
		t.Errorf("serial mismatch after parse")
	}
}

func TestParsePEMCert_InvalidPEM(t *testing.T) {
	_, err := parsePEMCert([]byte("not-a-cert"))
	if err == nil {
		t.Error("expected error for invalid PEM input")
	}
}

func TestParsePEMCert_EmptyInput(t *testing.T) {
	_, err := parsePEMCert(nil)
	if err == nil {
		t.Error("expected error for nil input")
	}
}

func TestResolveEnrollDevice_RefusesDeviceEnrolledAtAnotherHost(t *testing.T) {
	devs := map[uint64]*entities.Device{
		1: {ID: 1, BMCEnrollment: &entities.BMCEnrollment{Host: "10.0.0.9"}},
		2: {ID: 2, BMCEnrollment: &entities.BMCEnrollment{Host: "10.0.0.5"}},
		3: {ID: 3},
	}
	load := func(_ context.Context, id uint64) (*entities.Device, error) { return devs[id], nil }
	list := func(context.Context) ([]*entities.Device, error) { return nil, nil }

	_, err := resolveEnrollDevice(context.Background(), load, bmcControllers{devices: list}, 1, "10.0.0.5", 443)
	var mismatch bmc.ErrEnrollDeviceHostMismatch
	if !errors.As(err, &mismatch) || mismatch.DeviceID != 1 || mismatch.EnrolledHost != "10.0.0.9" || mismatch.Host != "10.0.0.5" {
		t.Fatalf("err = %v, want ErrEnrollDeviceHostMismatch for device 1", err)
	}
	if devs[1].BMCEnrollment.Host != "10.0.0.9" {
		t.Fatal("refused enrollment changed the other host's device")
	}
	// The same host (re-enroll) and a device with no enrollment are allowed.
	for _, id := range []uint64{2, 3} {
		dev, err := resolveEnrollDevice(context.Background(), load, bmcControllers{devices: list}, id, "10.0.0.5", 443)
		if err != nil || dev.ID != id {
			t.Fatalf("device %d: dev=%v err=%v", id, dev, err)
		}
	}
}

// ---------------------------------------------------------------------------
// TestEnrollCredentials
// ---------------------------------------------------------------------------

func TestEnrollCredentials_NoCredentialYet_ReturnsNil(t *testing.T) {
	ctx := context.Background()
	cs := newFakeCredStore()
	core := &enrollCore{credStore: cs}

	// credStore.Get returns error (not found) → enrollCredentials must return nil.
	_, err := enrollCredentials(ctx, "host", core)
	if err != nil {
		t.Errorf("enrollCredentials with absent credential: %v", err)
	}
}

func TestEnrollCredentials_ExistingCredential_ReturnsNil(t *testing.T) {
	ctx := context.Background()
	cs := newFakeCredStore()
	// Seed a credential so Get succeeds.
	creds := bmc.NewCredentialsFromStrings("admin", "password")
	if err := cs.Put(ctx, "host", creds); err != nil {
		t.Fatalf("seed: %v", err)
	}

	core := &enrollCore{credStore: cs}
	_, err := enrollCredentials(ctx, "host", core)
	if err != nil {
		t.Errorf("enrollCredentials with existing credential: %v", err)
	}
}

// ---------------------------------------------------------------------------
// TestBMCEnrollResult_DeviceStampFields
// ---------------------------------------------------------------------------

func TestRunEnrollCore_DeviceStamp_SetsEnrollmentFields(t *testing.T) {
	ctx := context.Background()
	newCert := testIssuedCertificate()
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newCert.Raw})
	const dnsName = "node-01-bmc.internal."

	var savedDev *entities.Device
	dev := &entities.Device{ID: 1}
	core := &enrollCore{
		resolver: &fakeResolver{},
		certIssuer: func(_ context.Context) (*x509.Certificate, []byte, []byte, error) {
			return newCert, leafPEM, nil, nil
		},
		dnsRegister: func(_ context.Context, _, _, _ string) (string, error) {
			return dnsName, nil
		},
		danePublish: func(_ context.Context, _, _ *x509.Certificate, _ string, _ uint16, _ string) error {
			return nil
		},
		deviceLoader: func(_ context.Context, _ uint64) (*entities.Device, error) {
			return dev, nil
		},
		deviceSaver: func(_ context.Context, d *entities.Device) error {
			savedDev = d
			return nil
		},
	}

	flags := enrollmentFlags{
		ReplaceCertificate: true,
		DNSRegister:        true,
		DANEPublish:        true,
	}
	_, err := runEnrollCore(ctx, 1, "host", "host:443", "internal.", flags, core)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if savedDev == nil || savedDev.BMCEnrollment == nil {
		t.Fatal("BMCEnrollment not set on device")
	}
	e := savedDev.BMCEnrollment
	if e.PinSPKISHA256 != certSPKISHA256(newCert) {
		t.Errorf("PinSPKISHA256 = %q, want new cert SPKI", e.PinSPKISHA256)
	}
	if e.DNSName != dnsName {
		t.Errorf("DNSName = %q, want %q", e.DNSName, dnsName)
	}
	if !e.TLSAPublished {
		t.Error("TLSAPublished should be true")
	}
	if e.CertSerial == "" {
		t.Error("CertSerial should be set")
	}
	if e.CertNotAfter.IsZero() {
		t.Error("CertNotAfter should be set")
	}
	if e.EnrolledAt.IsZero() {
		t.Error("EnrolledAt should be set")
	}
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// findStep asserts a step with the given name exists and that its OK flag
// matches wantOK. If wantDetailContains is non-empty, it must be a substring
// of the step's Detail. Returns the matched step.
func findStep(t *testing.T, result *BMCEnrollResult, name string, wantOK bool, wantDetailContains string) BMCEnrollStep {
	t.Helper()
	for _, s := range result.Steps {
		if s.Name == name {
			if s.OK != wantOK {
				t.Errorf("step %q: OK = %v, want %v (detail: %q)", name, s.OK, wantOK, s.Detail)
			}
			if wantDetailContains != "" && !containsStr(s.Detail, wantDetailContains) {
				t.Errorf("step %q detail = %q, want substring %q", name, s.Detail, wantDetailContains)
			}
			return s
		}
	}
	t.Errorf("step %q not found in result steps %v", name, stepNames(result))
	return BMCEnrollStep{}
}

func containsStr(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && (s == sub ||
		func() bool {
			for i := 0; i <= len(s)-len(sub); i++ {
				if s[i:i+len(sub)] == sub {
					return true
				}
			}
			return false
		}()))
}

func stepNames(result *BMCEnrollResult) []string {
	names := make([]string, len(result.Steps))
	for i, s := range result.Steps {
		names[i] = s.Name
	}
	return names
}
