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
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	baaserrors "github.com/jeremyhahn/go-quicbaas/sdk/go/errors"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/installer"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ipam/backends"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/netplan"
	sdnzone "github.com/jeremyhahn/go-trusted-platform/pkg/sdn/zone"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// newSDNTestApp builds the minimal App needed for initIPAMPools tests: an
// environment-4 SDN section, validated so its plan exists. Management and
// provisioning carry the documentation reference ranges as overrides.
func newSDNTestApp(t *testing.T, ipamCfg *sdn.IPAMConfig) *App {
	t.Helper()
	app := &App{
		Logger: logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard),
		SDNConfig: &sdn.Config{
			Enabled: true,
			Environment: &netplan.Environment{ID: 18, Base: netip.MustParsePrefix("198.0.0.0/8"), Overrides: []netplan.Override{
				{Zone: sdnzone.ZoneManagement, Subnet: netip.MustParsePrefix("198.51.100.0/24")},
				{Zone: sdnzone.ZoneProvisioning, Subnet: netip.MustParsePrefix("192.0.2.0/24")},
			}},
			IPAM: ipamCfg,
		},
	}
	if err := app.SDNConfig.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	return app
}

// ─────────────────────────────────────────────────────────────────────────────
// Backend dispatch
// ─────────────────────────────────────────────────────────────────────────────

func TestInitIPAMPools_MemoryDefault(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	// Backend intentionally empty → should default to memory.
	app := newSDNTestApp(t, &sdn.IPAMConfig{})

	if err := app.initIPAMPools(ctx); err != nil {
		t.Fatalf("initIPAMPools: %v", err)
	}
	if app.ipamAllocator == nil {
		t.Fatal("ipamAllocator must be set after initIPAMPools")
	}
	if _, err := app.ipamAllocator.GetPoolByName(ctx, "control-plane"); err != nil {
		t.Fatalf("plan pool: %v", err)
	}
}

// TestInitIPAMPools_NoIPAMSectionUsesMemory seeds the plan on a controller
// without an ipam section.
func TestInitIPAMPools_NoIPAMSectionUsesMemory(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	app := newSDNTestApp(t, nil)
	if err := app.initIPAMPools(ctx); err != nil {
		t.Fatalf("initIPAMPools: %v", err)
	}
	if _, err := app.ipamAllocator.GetPoolByName(ctx, "control-plane"); err != nil {
		t.Fatalf("plan pool: %v", err)
	}
}

func TestInitIPAMPools_UnknownBackend(t *testing.T) {
	t.Parallel()

	// Validation rejects the name first; the factory lookup is the second
	// line of defence for a config that skipped Validate.
	app := newSDNTestApp(t, &sdn.IPAMConfig{})
	app.SDNConfig.IPAM.Backend = "redis"
	err := app.initIPAMPools(context.Background())
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "redis" {
		t.Fatalf("want ErrIPAMBackendUnknown{redis}, got %v", err)
	}
}

func TestInitIPAMPools_DHTBackendRemoved(t *testing.T) {
	t.Parallel()

	app := newSDNTestApp(t, &sdn.IPAMConfig{})
	app.SDNConfig.IPAM.Backend = "dht"
	var target sdn.ErrIPAMBackendUnknown
	if err := app.initIPAMPools(context.Background()); !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
}

// TestStartSDN_DHTBackendIsFatal drives the App.Init SDN step: a removed
// backend name fails startup with the configuration error, and no
// allocator is registered in its place.
func TestStartSDN_DHTBackendIsFatal(t *testing.T) {
	t.Parallel()

	app := newSDNTestApp(t, &sdn.IPAMConfig{})
	app.SDNConfig.IPAM.Backend = "dht"
	app.sdnLinksUp = true // the factory-lookup path, past link bring-up
	var target sdn.ErrIPAMBackendUnknown
	if err := app.startSDN(context.Background()); !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if app.ipamAllocator != nil {
		t.Fatal("no IPAM allocator may be registered after a rejected backend")
	}

	app = newSDNTestApp(t, &sdn.IPAMConfig{})
	app.SDNConfig.IPAM.Backend = "dht"
	if err := app.startSDN(context.Background()); !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("validation path: want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if app.ipamAllocator != nil {
		t.Fatal("no IPAM allocator may be registered after a rejected backend")
	}
}

// TestStartSDN_DHTBackendFatalWithOVSError keeps the removed backend fatal
// when the OVS section is invalid too. A standalone node can reach startSDN
// with no earlier SDN validation; the OVS error alone is deferred, and it
// must not hide the backend error and let platformd serve in-memory IPAM
// in place of "dht" (#3352).
func TestStartSDN_DHTBackendFatalWithOVSError(t *testing.T) {
	t.Parallel()

	app := newSDNTestApp(t, &sdn.IPAMConfig{})
	app.SDNConfig.OVS = &sdn.OVSConfig{} // no socket: an OVS validation error
	app.SDNConfig.IPAM.Backend = "dht"
	var target sdn.ErrIPAMBackendUnknown
	if err := app.startSDN(context.Background()); !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if app.ipamAllocator != nil {
		t.Fatal("no IPAM allocator may be registered after a rejected backend")
	}
}

// TestInit_DHTBackendOpensNoDatastore fails App.Init on a removed backend
// before the datastores start: a rejected startup leaves no QuicBaaS
// factory and no data directory behind to block a retry (#3352). Not
// parallel: it replaces initStoresFn.
func TestInit_DHTBackendOpensNoDatastore(t *testing.T) {
	starts := 0
	original := initStoresFn
	initStoresFn = func(*App) error {
		starts++
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })

	root := t.TempDir()
	platformDir := filepath.Join(root, "platform")
	a := NewApp()
	a.TPMConfig.Device = "/dev/null" // skip the config-file load
	a.LogDir = filepath.Join(root, "log")
	a.PlatformDir = platformDir
	a.Hostname = "node-1"
	a.SDNConfig = &sdn.Config{
		Enabled: true,
		Environment: &netplan.Environment{ID: 18, Base: netip.MustParsePrefix("198.0.0.0/8"), Overrides: []netplan.Override{
			{Zone: sdnzone.ZoneManagement, Subnet: netip.MustParsePrefix("198.51.100.0/24")},
			{Zone: sdnzone.ZoneProvisioning, Subnet: netip.MustParsePrefix("192.0.2.0/24")},
		}},
		IPAM: &sdn.IPAMConfig{Backend: "dht"},
	}

	_, err := a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if starts != 0 {
		t.Fatalf("datastores started %d time(s) for a rejected backend", starts)
	}
	if a.daoFactory != nil {
		t.Fatal("a QuicBaaS factory was created for a rejected backend")
	}
	if _, statErr := os.Stat(platformDir); !os.IsNotExist(statErr) {
		t.Fatalf("data directory %s was opened for a rejected backend (stat: %v)", platformDir, statErr)
	}
}

// lifecycleFactoryStub is a started datastore factory that records Stop:
// only the lifecycle methods are implemented.
type lifecycleFactoryStub struct {
	datastore.Factory
	started bool
	stops   int
}

func (f *lifecycleFactoryStub) Start(context.Context) error { f.started = true; return nil }
func (f *lifecycleFactoryStub) Stop(context.Context) error  { f.started = false; f.stops++; return nil }
func (f *lifecycleFactoryStub) IsStarted() bool             { return f.started }

// secretsFileBackendApp builds an App whose sdn.ipam.backend is a
// secrets.file reference to a file holding backend, with the file://
// resolver enabled.
func secretsFileBackendApp(t *testing.T, backend string) *App {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "ipam-backend")
	if err := os.WriteFile(path, []byte(backend), 0o600); err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	a.TPMConfig.Device = "/dev/null" // skip the config-file load
	a.LogDir = filepath.Join(root, "log")
	a.PlatformDir = filepath.Join(root, "platform")
	a.Hostname = "node-1"
	a.SecretsConfig = &SecretsConfig{Enabled: true, File: true}
	a.SDNConfig = &sdn.Config{
		Enabled: true,
		Environment: &netplan.Environment{ID: 18, Base: netip.MustParsePrefix("198.0.0.0/8"), Overrides: []netplan.Override{
			{Zone: sdnzone.ZoneManagement, Subnet: netip.MustParsePrefix("198.51.100.0/24")},
			{Zone: sdnzone.ZoneProvisioning, Subnet: netip.MustParsePrefix("192.0.2.0/24")},
		}},
		IPAM: &sdn.IPAMConfig{Backend: "file://" + path},
	}
	return a
}

// TestInit_SecretsFileDHTBackendOpensNoDatastore gives the removed backend
// through a secrets.file reference: the preflight resolves the file and
// refuses its value before the datastores start, so a standalone startup
// opens no QuicBaaS factory for it (#3385). Not parallel: it replaces
// initStoresFn.
func TestInit_SecretsFileDHTBackendOpensNoDatastore(t *testing.T) {
	starts := 0
	original := initStoresFn
	initStoresFn = func(*App) error {
		starts++
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })

	a := secretsFileBackendApp(t, "dht")
	_, err := a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if starts != 0 || a.daoFactory != nil {
		t.Fatalf("datastores started %d time(s) for a rejected file-backed backend", starts)
	}
}

// objectStorageStub stands in for the QuicBaaS object storage client: only
// its identity matters.
type objectStorageStub struct {
	objectstorage.Client
}

// TestInit_RejectedBackendRetryStartsNewFactory refuses a backend whose
// resolved value is known only after the datastores opened (here the file
// changes after the preflight read it), then retries Init on the same App
// with corrected configuration. The refusal stops the factory and detaches
// the factory and storage handles, so the retry starts a new factory
// instead of reusing the closed one (#3385). Not parallel: it replaces
// initStoresFn.
func TestInit_RejectedBackendRetryStartsNewFactory(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	reference := a.SDNConfig.IPAM.Backend
	path := strings.TrimPrefix(reference, "file://")

	var factories []*lifecycleFactoryStub
	original := initStoresFn
	initStoresFn = func(a *App) error {
		if a.daoFactory == nil {
			factory := &lifecycleFactoryStub{}
			factories = append(factories, factory)
			a.daoFactory = factory
			if err := factory.Start(context.Background()); err != nil {
				return err
			}
		}
		if a.Storage == nil {
			a.Storage = &objectStorageStub{}
		}
		if len(factories) == 1 {
			// The value changes after the preflight: it stands in for a
			// reference resolvable only once the datastores are up.
			a.SDNConfig.IPAM.Backend = "dht"
		}
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })

	_, err := a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if len(factories) != 1 || factories[0].stops != 1 || factories[0].IsStarted() {
		t.Fatalf("first factory not stopped after a rejected backend (%d factories)", len(factories))
	}
	if a.daoFactory != nil || a.Storage != nil {
		t.Fatal("the rejected attempt left its factory or storage handle attached")
	}

	// The operator corrects the configuration and retries on the same App.
	if err := os.WriteFile(path, []byte("memory"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.SDNConfig.IPAM.Backend = reference
	// A provisioning listener outside its zone stops the retry at the
	// next configuration check after the backend's, before the steps a
	// unit test cannot run.
	a.WebServices = []*v1.Config{{Name: "provisioning", TLSPort: 8081,
		Surface: v1.SurfaceProvisioning, BindHost: "203.0.113.10"}}
	_, err = a.Init(context.Background(), nil)
	var wsErr ErrWebServiceValidation
	if !errors.As(err, &wsErr) {
		t.Fatalf("want the retry past the backend check, stopped at ErrWebServiceValidation, got %v", err)
	}
	if len(factories) != 2 {
		t.Fatalf("retry started %d new factories, want 1", len(factories)-1)
	}
	if a.daoFactory != factories[1] || !factories[1].IsStarted() {
		t.Fatal("retry did not attach a new started factory")
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("retry resolved the backend to %q, want memory", got)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend after the retry = %q, want the reference %q", got, reference)
	}
}

// TestInit_DatastoreBackedBackendRefusedThenRetried drives Init end to end
// on a real embedded QuicBaaS factory with the IPAM backend given as a
// kms:// reference, which only the datastores can resolve. The first
// attempt resolves it to a backend platformd does not build: Init refuses
// it after the datastores opened, stops the factory and detaches it. The
// operator stores a supported backend, and the retry on the same App
// starts a new factory, resolves the reference through it and passes the
// backend check (#3430). Not parallel: it replaces initStoresFn.
func TestInit_DatastoreBackedBackendRefusedThenRetried(t *testing.T) {
	const kmsPath = "sdn/ipam-backend"
	reference := "kms://" + kmsPath
	a := secretsFileBackendApp(t, "memory")
	a.SecretsConfig = &SecretsConfig{Enabled: true, LocalKMS: true}
	a.SDNConfig.IPAM.Backend = reference

	// The value the operator has stored at the reference when each
	// attempt's datastores open.
	stored := []string{"dht", "memory"}
	var factories []*quicbaas.Factory
	original := initStoresFn
	initStoresFn = func(a *App) error {
		if a.daoFactory == nil {
			factory, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), a.Logger, nil)
			if err != nil {
				return err
			}
			if err := factory.Start(context.Background()); err != nil {
				return err
			}
			factories = append(factories, factory)
			a.daoFactory = factory
			t.Cleanup(func() { _ = factory.Stop(context.Background()) })
		}
		if a.Storage == nil {
			a.Storage = &objectStorageStub{}
		}
		store := a.secureBootSecretStore()
		if store == nil {
			return errors.New("the started factory serves no SecretsService")
		}
		_, err := store.StoreSecret(context.Background(), &service.StoreSecretRequest{
			Name: kmsPath, Data: []byte(stored[len(factories)-1])})
		return err
	}
	t.Cleanup(func() { initStoresFn = original })

	_, err := a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if len(factories) != 1 || !factories[0].IsClosed() {
		t.Fatalf("the refused attempt did not stop its factory (%d factories)", len(factories))
	}
	if a.daoFactory != nil || a.Storage != nil || a.heldStores.anyHeld() {
		t.Fatal("the refused attempt left its factory or storage handle attached")
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend after the refused attempt = %q, want the reference %q", got, reference)
	}

	// A provisioning listener outside its zone stops the retry at the
	// next configuration check after the backend's, before the steps a
	// unit test cannot run.
	a.WebServices = []*v1.Config{{Name: "provisioning", TLSPort: 8081,
		Surface: v1.SurfaceProvisioning, BindHost: "203.0.113.10"}}
	_, err = a.Init(context.Background(), nil)
	var wsErr ErrWebServiceValidation
	if !errors.As(err, &wsErr) {
		t.Fatalf("want the retry past the backend check, stopped at ErrWebServiceValidation, got %v", err)
	}
	if len(factories) != 2 || a.daoFactory != factories[1] || !factories[1].IsStarted() {
		t.Fatalf("the retry did not attach a new started factory (%d factories)", len(factories))
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("retry resolved the backend to %q, want memory", got)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend after the retry = %q, want the reference %q", got, reference)
	}
}

// closeCountingTPM counts Close calls; the SO PIN handoff stand-in below
// attaches it as the TPM a refused Init attempt opened.
type closeCountingTPM struct {
	xkmssdk.TrustedPlatformModule
	closes int
}

func (t *closeCountingTPM) Close() error {
	t.closes++
	return nil
}

// A refused Init attempt that opened the TPM (the SO PIN handoff does, when
// the staged PIN differs from the stored one) closes it and detaches it, its
// certificate store and the random source: their stores sit on the storage
// the attempt abandons, so a retry must open its own (#3385).
func TestInit_RejectedBackendClosesTPMTheAttemptOpened(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")

	tpm := &closeCountingTPM{}
	original := initStoresFn
	initStoresFn = func(a *App) error {
		if a.daoFactory == nil {
			factory := &lifecycleFactoryStub{}
			a.daoFactory = factory
			if err := factory.Start(context.Background()); err != nil {
				return err
			}
		}
		if a.Storage == nil {
			a.Storage = &objectStorageStub{}
		}
		// Stand-ins: the handoff opens the TPM on this attempt's storage,
		// and the backend value Init validates is refused.
		a.TPM = tpm
		a.TPMCertStore = struct{ xkmssdk.TPMCertificateStorer }{}
		a.Random = tpm
		a.SDNConfig.IPAM.Backend = "dht"
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })

	_, err := a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if tpm.closes != 1 {
		t.Fatalf("refused attempt closed its TPM %d times, want 1", tpm.closes)
	}
	if a.TPM != nil || a.TPMCertStore != nil || a.Random != nil {
		t.Fatal("the refused attempt left its TPM, certificate store or random source attached")
	}
}

// A TPM attached before the attempt is not the attempt's to close.
func TestAbandonStores_KeepsTPMTheAttemptDidNotOpen(t *testing.T) {
	t.Parallel()

	tpm := &closeCountingTPM{}
	a := &App{TPM: tpm, Random: tpm}
	if err := a.abandonStores(context.Background(), false, false, false); err != nil {
		t.Fatal(err)
	}
	if tpm.closes != 0 || a.TPM == nil || a.Random == nil {
		t.Fatal("abandonStores closed or detached a TPM the attempt did not open")
	}
}

// TestPreflightSDNBackend_UnresolvableReferenceRefused refuses, before the
// datastores open, a reference that secret resolution will never resolve:
// secrets disabled, or a file:// reference with the file resolver off
// (#3385). A reference that needs the datastores still passes.
func TestPreflightSDNBackend_UnresolvableReferenceRefused(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		secrets *SecretsConfig
		backend string
		refused bool
	}{
		{name: "no secrets section", secrets: nil, refused: true},
		{name: "secrets disabled", secrets: &SecretsConfig{File: true}, refused: true},
		{name: "file resolver off", secrets: &SecretsConfig{Enabled: true}, refused: true},
		{name: "file resolved", secrets: &SecretsConfig{Enabled: true, File: true}},
		{name: "kms reference", secrets: &SecretsConfig{Enabled: true}, backend: "kms://sdn/ipam-backend"},
		{name: "kms reference secrets off", secrets: nil, backend: "kms://sdn/ipam-backend", refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a := secretsFileBackendApp(t, "memory")
			a.SecretsConfig = tc.secrets
			if tc.backend != "" {
				a.SDNConfig.IPAM.Backend = tc.backend
			}
			err := a.preflightSDNBackend(context.Background())
			var target sdn.ErrIPAMBackendUnknown
			if tc.refused != errors.As(err, &target) {
				t.Fatalf("refused = %v, want %v (err %v)", err != nil, tc.refused, err)
			}
			if !tc.refused && err != nil {
				t.Fatalf("preflight: %v", err)
			}
		})
	}
}

// TestPreflightSDNBackend_UnreadableFileRefused fails the preflight when the
// file:// reference cannot be read, before the datastores open.
func TestPreflightSDNBackend_UnreadableFileRefused(t *testing.T) {
	t.Parallel()

	a := secretsFileBackendApp(t, "memory")
	a.SDNConfig.IPAM.Backend = "file://" + filepath.Join(t.TempDir(), "missing")
	if err := a.preflightSDNBackend(context.Background()); err == nil {
		t.Fatal("want an error for an unreadable backend file")
	}
}

// TestSecretsFileValidBackend gives a backend platformd builds through a
// secrets.file reference: the preflight lets the reference through, the
// resolved value passes the check, and the SDN step builds its allocator.
func TestSecretsFileValidBackend(t *testing.T) {
	t.Parallel()

	a := secretsFileBackendApp(t, "memory")
	a.Logger = logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard)
	reference := a.SDNConfig.IPAM.Backend
	if err := a.preflightSDNBackend(context.Background()); err != nil {
		t.Fatalf("preflight must let a secret reference through, got %v", err)
	}
	if _, err := a.ProcessSecrets(context.Background(), a.SecretsConfig); err != nil {
		t.Fatalf("ProcessSecrets: %v", err)
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("backend resolved to %q, want memory", got)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend = %q, want the configured reference %q", got, reference)
	}
	if err := a.validateSDNBackend(); err != nil {
		t.Fatalf("resolved backend refused: %v", err)
	}
	// Past link bring-up (no OVS in a unit test), which derives the plan.
	if err := a.validateSDNConfig(); err != nil {
		t.Fatalf("Validate after resolution: %v", err)
	}
	a.sdnLinksUp = true
	if err := a.startSDN(context.Background()); err != nil {
		t.Fatalf("startSDN: %v", err)
	}
	if a.ipamAllocator == nil {
		t.Fatal("no IPAM allocator after a valid backend")
	}
}

// Preflight keeps the file-backed backend it checked: the App holds the
// name, the reference stays in the config, and secret resolution does not
// read the file again, so a later change to it cannot reach the backend
// Init uses (#3385).
func TestPreflightSDNBackend_StoresResolvedFileBackend(t *testing.T) {
	t.Parallel()

	a := secretsFileBackendApp(t, "memory")
	a.Logger = logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard)
	path := strings.TrimPrefix(a.SDNConfig.IPAM.Backend, "file://")
	if err := a.preflightSDNBackend(context.Background()); err != nil {
		t.Fatalf("preflight: %v", err)
	}
	if got := a.SDNConfig.IPAM.Backend; got != "file://"+path {
		t.Fatalf("preflight replaced the reference in the config with %q", got)
	}
	if a.sdnIPAMBackendName != "memory" {
		t.Fatalf("backend after preflight = %q, want memory", a.sdnIPAMBackendName)
	}

	if err := os.WriteFile(path, []byte("bogus"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ProcessSecrets(context.Background(), a.SecretsConfig); err != nil {
		t.Fatalf("ProcessSecrets: %v", err)
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("backend Init uses = %q, want memory", got)
	}
	if err := a.validateSDNBackend(); err != nil {
		t.Fatalf("validateSDNBackend: %v", err)
	}
}

// TestValidateSDNBackend_UnresolvedReferenceRefused keeps a reference that
// was never resolved (secrets resolution off) from passing the check
// after ProcessSecrets.
func TestValidateSDNBackend_UnresolvedReferenceRefused(t *testing.T) {
	t.Parallel()

	// Secret resolution replaces a file:// reference the preflight checked,
	// so the reference reaches validateSDNBackend as it stands only when
	// nothing resolved it.
	a := secretsFileBackendApp(t, "memory")
	var target sdn.ErrIPAMBackendUnknown
	if err := a.validateSDNBackend(); !errors.As(err, &target) {
		t.Fatalf("want ErrIPAMBackendUnknown for an unresolved reference, got %v", err)
	}
}

// TestStartSDN_RuntimeFailureDeferred keeps runtime unavailability
// non-fatal: a quicbaas backend without its client logs and continues.
func TestStartSDN_RuntimeFailureDeferred(t *testing.T) {
	t.Parallel()

	app := newSDNTestApp(t, &sdn.IPAMConfig{Backend: "quicbaas"})
	app.sdnLinksUp = true
	if err := app.startSDN(context.Background()); err != nil {
		t.Fatalf("runtime failure must be deferred, got %v", err)
	}
}

func TestInitIPAMPools_QuicBaaSBackendWithoutClient(t *testing.T) {
	t.Parallel()

	// App has no daoFactory → QuicBaaSSDKClient() returns nil.
	app := newSDNTestApp(t, &sdn.IPAMConfig{Backend: "quicbaas"})
	err := app.initIPAMPools(context.Background())
	var target sdn.ErrIPAMBackendUnconfigured
	if !errors.As(err, &target) || target.Backend != "quicbaas" {
		t.Fatalf("want ErrIPAMBackendUnconfigured{quicbaas}, got %v", err)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Seeding semantics
// ─────────────────────────────────────────────────────────────────────────────

// TestInitIPAMPools_SeedsThePlan creates one pool per zone (gateway reserved,
// DHCP range from .50) and the IPAM ranges, and leaves the tenant default
// range unseeded.
func TestInitIPAMPools_SeedsThePlan(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	app := newSDNTestApp(t, nil)
	if err := app.initIPAMPools(ctx); err != nil {
		t.Fatalf("initIPAMPools: %v", err)
	}

	prov, err := app.ipamAllocator.GetPoolByName(ctx, "provisioning")
	if err != nil {
		t.Fatalf("provisioning pool: %v", err)
	}
	if prov.CIDR.String() != "192.0.2.0/24" || prov.Zone != "provisioning" || prov.Gateway.String() != "192.0.2.1" {
		t.Errorf("provisioning pool = %+v", prov)
	}
	if prov.RangeStart.String() != "192.0.2.50" || prov.RangeEnd.String() != "192.0.2.254" {
		t.Errorf("provisioning range = %s-%s", prov.RangeStart, prov.RangeEnd)
	}
	if len(prov.Reserved) != 1 || prov.Reserved[0].String() != "192.0.2.1/32" {
		t.Errorf("provisioning reserved = %v", prov.Reserved)
	}

	tun, err := app.ipamAllocator.GetPoolByName(ctx, "tunnel-p2p")
	if err != nil {
		t.Fatalf("tunnel pool: %v", err)
	}
	if len(tun.Reserved) != 1 || tun.Reserved[0].String() != "198.18.128.0/31" {
		t.Errorf("tunnel reserved = %v", tun.Reserved)
	}
	if _, err := app.ipamAllocator.GetPoolByName(ctx, "tenant-default"); err == nil {
		t.Error("the tenant default range is carved, never seeded as one pool")
	}
}

// TestIPAMSeedPools_NeedsPlan refuses to seed without a plan.
func TestIPAMSeedPools_NeedsPlan(t *testing.T) {
	t.Parallel()

	app := &App{
		Logger:    logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard),
		SDNConfig: &sdn.Config{Enabled: true},
	}
	if _, err := app.ipamSeedPools(); !errors.As(err, new(sdn.ErrEnvironmentRequired)) {
		t.Fatalf("want ErrEnvironmentRequired, got %v", err)
	}
	if _, err := app.seedIPAMPools(context.Background(), backends.NewMemoryBackend()); err == nil {
		t.Fatal("seeding without a plan must fail")
	}
}

// TestInitIPAMPools_PlanPoolsAreReadOnly creates only the plan's pools,
// refuses to change or delete each of them, and leaves a pool made through the
// allocator writable.
func TestInitIPAMPools_PlanPoolsAreReadOnly(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	app := newSDNTestApp(t, &sdn.IPAMConfig{Backend: "memory"})
	if err := app.initIPAMPools(ctx); err != nil {
		t.Fatalf("initIPAMPools: %v", err)
	}
	pools, err := app.ipamAllocator.ListPools(ctx)
	if err != nil {
		t.Fatalf("ListPools: %v", err)
	}
	if want := len(app.SDNConfig.Plan().Pools()); len(pools) != want {
		t.Fatalf("%d pools, want the plan's %d", len(pools), want)
	}
	for _, pool := range pools {
		if err := app.ipamAllocator.UpdatePool(ctx, pool); !errors.Is(err, ipam.ErrPoolReadOnly) {
			t.Errorf("update %s: %v, want ErrPoolReadOnly", pool.Name, err)
		}
		if err := app.ipamAllocator.DeletePool(ctx, pool.ID); !errors.Is(err, ipam.ErrPoolReadOnly) {
			t.Errorf("delete %s: %v, want ErrPoolReadOnly", pool.Name, err)
		}
	}

	lab := &ipam.Pool{ID: "lab", Name: "lab", CIDR: netip.MustParsePrefix("203.0.113.0/24")}
	if err := app.ipamAllocator.CreatePool(ctx, lab); err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	if err := app.ipamAllocator.DeletePool(ctx, lab.ID); err != nil {
		t.Fatalf("DeletePool: %v", err)
	}
}

// TestInitIPAMPools_SeedIdempotent verifies that seeding twice does not fail
// and does not mutate or recreate the pre-existing pool.
func TestInitIPAMPools_SeedIdempotent(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	app := newSDNTestApp(t, &sdn.IPAMConfig{
		Backend: "memory",
	})

	if err := app.initIPAMPools(ctx); err != nil {
		t.Fatalf("first initIPAMPools: %v", err)
	}

	// Allocate an IP so we can detect if the pool was recreated (which would
	// wipe the allocation).
	alloc, err := app.ipamAllocator.Allocate(ctx, &ipam.AllocationRequest{
		PoolID:   "control-plane",
		DeviceID: "probe-device",
	})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}

	// Re-seed the SAME allocator, which is what a restart against a persistent
	// backend does: the pool already exists, so the seed must be a no-op.
	// Seeding is exercised directly rather than by substituting a constructor
	// in ipamBackendFactory — that map is read by every concurrent
	// initIPAMPools caller and writing it from a test is a data race (#37).
	existingAllocator := app.ipamAllocator
	if _, err := app.seedIPAMPools(ctx, existingAllocator); err != nil {
		t.Fatalf("second seedIPAMPools: %v", err)
	}

	retrieved, err := existingAllocator.GetAllocation(ctx, alloc.IP)
	if err != nil {
		t.Fatalf("GetAllocation after second init: %v", err)
	}
	if retrieved.IP != alloc.IP {
		t.Errorf("allocation IP changed after re-seed: want %v, got %v", alloc.IP, retrieved.IP)
	}
}

// TestInitIPAMPools_ExistingPoolNotOverwritten verifies that an existing pool
// in the backend is not modified when the seed runs again.
func TestInitIPAMPools_ExistingPoolNotOverwritten(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	existingBackend := backends.NewMemoryBackend()
	if err := existingBackend.CreatePool(ctx, &ipam.Pool{
		ID:         "control-plane",
		Name:       "control-plane",
		CIDR:       netip.MustParsePrefix("198.18.6.0/24"),
		Gateway:    netip.MustParseAddr("198.18.6.1"),
		Reserved:   []netip.Prefix{netip.MustParsePrefix("198.18.6.1/32")},
		RangeStart: netip.MustParseAddr("198.18.6.50"),
		RangeEnd:   netip.MustParseAddr("198.18.6.254"),
		Zone:       "management", // set by a previous runtime write
	}); err != nil {
		t.Fatalf("pre-seed CreatePool: %v", err)
	}

	app := newSDNTestApp(t, nil)
	if _, err := app.seedIPAMPools(ctx, existingBackend); err != nil {
		t.Fatalf("seedIPAMPools: %v", err)
	}

	pool, err := existingBackend.GetPoolByName(ctx, "control-plane")
	if err != nil {
		t.Fatalf("GetPoolByName: %v", err)
	}
	if pool.Zone != "management" {
		t.Errorf("existing pool Zone was modified: want %q, got %q", "management", pool.Zone)
	}
}

// TestSeedIPAMPools_RefusesDrift refuses a stored pool that has a plan
// pool's name but another prefix (a pool from an earlier network model)
// instead of silently keeping it.
func TestSeedIPAMPools_RefusesDrift(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	backend := backends.NewMemoryBackend()
	if err := backend.CreatePool(ctx, &ipam.Pool{
		ID: "provisioning", Name: "provisioning", CIDR: netip.MustParsePrefix("203.0.113.0/24"),
	}); err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	app := newSDNTestApp(t, nil)
	_, err := app.seedIPAMPools(ctx, backend)
	var target ErrSDNIPAMPoolDrift
	if !errors.As(err, &target) || target.Pool != "provisioning" {
		t.Fatalf("want ErrSDNIPAMPoolDrift{provisioning}, got %v", err)
	}
	for _, want := range []string{"203.0.113.0/24", "192.0.2.0/24", "re-bootstrap"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message %q lacks %q", err.Error(), want)
		}
	}
}

// TestSeedIPAMPools_CreateFailure surfaces a backend refusal as
// ErrSDNIPAMPoolCreate.
func TestSeedIPAMPools_CreateFailure(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	backend := backends.NewMemoryBackend()
	// An overlapping pool under another name makes CreatePool refuse.
	if err := backend.CreatePool(ctx, &ipam.Pool{ID: "squatter", Name: "squatter", CIDR: netip.MustParsePrefix("198.18.0.0/16")}); err != nil {
		t.Fatalf("CreatePool: %v", err)
	}
	app := newSDNTestApp(t, nil)
	var target ErrSDNIPAMPoolCreate
	if _, err := app.seedIPAMPools(ctx, backend); !errors.As(err, &target) {
		t.Fatalf("want ErrSDNIPAMPoolCreate, got %v", err)
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// DHCP zones
// ─────────────────────────────────────────────────────────────────────────────

// TestDHCPZones serves only zones whose policy lists dhcp and on which the
// host holds an address.
func TestDHCPZones(t *testing.T) {
	t.Parallel()

	app := newSDNTestApp(t, nil)
	app.NetworkConfig = &installer.NetworkConfig{Bonds: []installer.BondConfig{{
		Name: "bond0",
		VLANs: []installer.BondVLANConfig{
			{Zone: "control-plane", IPv4Address: "198.18.6.10/24"},
		},
	}}}
	if got := app.dhcpZones(); len(got) != 0 {
		t.Fatalf("a reference control-plane node serves no DHCP, got %v", got)
	}

	app.NetworkConfig.Bonds[0].VLANs = append(app.NetworkConfig.Bonds[0].VLANs,
		installer.BondVLANConfig{Zone: "provisioning", IPv4Address: "192.0.2.2/24"},
		installer.BondVLANConfig{Zone: "storage", IPv4Address: "198.18.7.2/24"},
		installer.BondVLANConfig{Zone: "quarantine"}, // no address held
	)
	got := app.dhcpZones()
	if len(got) != 1 || got[0] != sdnzone.ZoneProvisioning {
		t.Fatalf("dhcp zones = %v, want [provisioning]", got)
	}
}

// TestLogDHCPStatus warns when dhcp is enabled but nothing qualifies.
func TestLogDHCPStatus(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	app := newSDNTestApp(t, nil)
	app.Logger = logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, &buf)
	app.SDNConfig.DHCP = &sdn.DHCPConfig{Enabled: true, Interface: "zone1805"}
	app.logDHCPStatus()
	if !strings.Contains(buf.String(), "serves no DHCP") {
		t.Fatalf("log %q", buf.String())
	}

	buf.Reset()
	app.NetworkConfig = &installer.NetworkConfig{Bonds: []installer.BondConfig{{
		VLANs: []installer.BondVLANConfig{{Zone: "quarantine", IPv4Address: "198.18.4.2/24"}},
	}}}
	app.logDHCPStatus()
	if !strings.Contains(buf.String(), `"zone":"quarantine"`) {
		t.Fatalf("log %q", buf.String())
	}

	buf.Reset()
	app.SDNConfig.DHCP.Enabled = false
	app.logDHCPStatus()
	if buf.Len() != 0 {
		t.Fatalf("disabled dhcp logs nothing, got %q", buf.String())
	}
}

// ─────────────────────────────────────────────────────────────────────────────
// Type round-trips
// ─────────────────────────────────────────────────────────────────────────────

func TestPool_ZoneClone(t *testing.T) {
	t.Parallel()

	p := &ipam.Pool{
		ID:   "test",
		Name: "test",
		CIDR: netip.MustParsePrefix("192.0.2.0/24"),
		Zone: "management",
	}
	clone := p.Clone()
	if clone.Zone != "management" {
		t.Errorf("Clone() did not preserve Zone: got %q", clone.Zone)
	}
}

func TestAllocation_ZoneClone(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	b := backends.NewMemoryBackend()
	defer b.Close()

	if err := b.CreatePool(ctx, &ipam.Pool{
		ID:   "z-pool",
		Name: "z-pool",
		CIDR: netip.MustParsePrefix("192.0.2.0/24"),
		Zone: "quarantine",
	}); err != nil {
		t.Fatalf("CreatePool: %v", err)
	}

	alloc, err := b.Allocate(ctx, &ipam.AllocationRequest{
		PoolID:   "z-pool",
		DeviceID: "d",
	})
	if err != nil {
		t.Fatalf("Allocate: %v", err)
	}

	clone := alloc.Clone()
	if clone.Zone != "quarantine" {
		t.Errorf("Clone() did not preserve Zone: got %q", clone.Zone)
	}
}

func TestAllocationRequest_ZoneClone(t *testing.T) {
	t.Parallel()

	req := &ipam.AllocationRequest{
		PoolID:   "p",
		DeviceID: "d",
		Zone:     "storage",
	}
	clone := req.Clone()
	if clone.Zone != "storage" {
		t.Errorf("AllocationRequest.Clone() did not preserve Zone: got %q", clone.Zone)
	}
}

// getKVClient answers every KV Get with resp and err.
type getKVClient struct {
	quicbaassdk.KVClient
	resp *service.GetResponse
	err  error
}

func (k *getKVClient) Get(context.Context, *service.GetRequest) (*service.GetResponse, error) {
	return k.resp, k.err
}

// A KV Get answers a miss with a typed not-found error, never Found=false.
// The IPAM backend reads found=false as "absent" (CreatePool's existence
// check), so the adapter must translate the miss rather than fail the call.
func TestSDKIPAMClientGet_MissIsNotFound(t *testing.T) {
	misses := map[string]error{
		"embedded transport": quicbaassdk.NewDatabaseError(quicbaassdk.ErrNotFound, "service.Get", "ipam/pool not found: 7"),
		"remote transport":   baaserrors.NewNotFound("kv.Get", "ipam/pool not found"),
	}
	for name, miss := range misses {
		t.Run(name, func(t *testing.T) {
			c := &sdkIPAMClient{sdk: &kvOnlyClient{kv: &getKVClient{err: miss}}}
			data, found, err := c.Get(context.Background(), "ipam/pool", 7)
			if err != nil || found || data != nil {
				t.Fatalf("Get on a miss = (%v, %v, %v), want (nil, false, nil)", data, found, err)
			}
		})
	}
}

func TestSDKIPAMClientGet_StorageErrorPropagates(t *testing.T) {
	storageErr := quicbaassdk.NewDatabaseError(quicbaassdk.ErrUnavailable, "service.Get", "no leader")
	c := &sdkIPAMClient{sdk: &kvOnlyClient{kv: &getKVClient{err: storageErr}}}
	_, found, err := c.Get(context.Background(), "ipam/pool", 7)
	if !errors.Is(err, storageErr) || found {
		t.Fatalf("Get on a storage failure = (found %v, err %v), want the storage error", found, err)
	}
}

func TestSDKIPAMClientGet_Found(t *testing.T) {
	want := []byte(`{"id":"pool-a"}`)
	c := &sdkIPAMClient{sdk: &kvOnlyClient{kv: &getKVClient{resp: &service.GetResponse{Found: true, Data: want}}}}
	data, found, err := c.Get(context.Background(), "ipam/pool", 7)
	if err != nil || !found || !bytes.Equal(data, want) {
		t.Fatalf("Get on a hit = (%s, %v, %v), want (%s, true, nil)", data, found, err, want)
	}
}
