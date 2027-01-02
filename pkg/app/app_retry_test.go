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
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/objectstorage"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/platform/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// stubStoresFn replaces initStoresFn for the test with one that attaches a
// new started factory and object storage when none is attached, then runs
// after. It returns the factories it created.
func stubStoresFn(t *testing.T, after func(a *App)) *[]*lifecycleFactoryStub {
	t.Helper()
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
		if after != nil {
			after(a)
		}
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })
	return &factories
}

// stopAtWebServices gives the App a provisioning listener outside its zone:
// Init stops at that check, after the backend's, before the steps a unit
// test cannot run.
func stopAtWebServices(a *App) {
	a.WebServices = []*v1.Config{{Name: "provisioning", TLSPort: 8081,
		Surface: v1.SurfaceProvisioning, BindHost: "203.0.113.10"}}
}

// A bootstrap secret resolution that fails after the datastores opened
// stops the factory the attempt started and detaches its handles, so a
// retry starts a new factory (#3385). Not parallel: it replaces
// initStoresFn.
func TestInit_FailedSecretResolutionLeavesNoOpenFactory(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	path := strings.TrimPrefix(a.SDNConfig.IPAM.Backend, "file://")
	// The file goes away after the preflight read it, and another field
	// refers to it: secret resolution cannot read it. (The backend itself
	// is not read again: the preflight's name stands for it.)
	factories := stubStoresFn(t, func(a *App) {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
		a.Hostname = "file://" + path
	})

	_, err := a.Init(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "bootstrap secret resolution") {
		t.Fatalf("want a bootstrap secret resolution error, got %v", err)
	}
	if len(*factories) != 1 || (*factories)[0].stops != 1 || (*factories)[0].IsStarted() {
		t.Fatalf("factory not stopped after a failed secret resolution (%d factories)", len(*factories))
	}
	if a.daoFactory != nil || a.Storage != nil {
		t.Fatal("the failed attempt left its factory or storage handle attached")
	}
}

// A retried Init reads a file-backed IPAM backend again: an attempt that
// got past the backend check and failed later, then a corrected backend
// file, and the retry checks the file's new value (#3385). Not parallel: it
// replaces initStoresFn.
func TestInit_RetryRereadsFileBackedBackend(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	reference := a.SDNConfig.IPAM.Backend
	path := strings.TrimPrefix(reference, "file://")
	stubStoresFn(t, nil)
	stopAtWebServices(a)

	_, err := a.Init(context.Background(), nil)
	var wsErr ErrWebServiceValidation
	if !errors.As(err, &wsErr) {
		t.Fatalf("want the first attempt past the backend check, stopped at ErrWebServiceValidation, got %v", err)
	}

	if err := os.WriteFile(path, []byte("dht"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("retry did not read the changed backend file: want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend after the retry = %q, want the reference %q", got, reference)
	}
}

// A rejected Init attempt that created the factory detaches the object
// store and managed certificate store initStores built on its storage
// (#3385). Not parallel: it replaces initStoresFn.
func TestInit_RejectedAttemptDetachesObjectAndCertStores(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	stubStoresFn(t, func(a *App) {
		a.ObjectStore = struct{ object.ObjectStorer }{}
		a.ManagedCertStore = struct{ xkmssdk.CertStore }{}
		// The backend value Init validates after the stores opened is refused.
		a.SDNConfig.IPAM.Backend = "dht"
	})

	_, err := a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if a.ObjectStore != nil || a.ManagedCertStore != nil {
		t.Fatal("the rejected attempt left its object store or managed certificate store attached")
	}
}

// backendAttempt runs the steps of Init that decide the SDN IPAM backend, in
// Init's order: the preflight, secret resolution, and the check of the
// resolved name.
func backendAttempt(a *App) error {
	ctx := context.Background()
	if err := a.preflightSDNBackend(ctx); err != nil {
		return err
	}
	if _, err := a.ProcessSecrets(ctx, a.SecretsConfig); err != nil {
		return err
	}
	return a.validateSDNBackend()
}

// A backend given as a secret reference that needs secret resolution (the
// idevid:// resolver stands in for kms:// here) keeps its reference after a
// refused attempt, so a retry resolves it again and sees the value the
// secret holds now (#3385).
func TestInit_RetryResolvesRefusedSecretBackendAgain(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	a.Logger = logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard)
	secret := "dht"
	a.TPM = &mockTPM{
		idevidAttrsFn: func() (*xkmssdk.KeyAttributes, error) {
			return &xkmssdk.KeyAttributes{TPMAttributes: &xkmssdk.TPMAttributes{
				Handle: gotpm2.TPMHandle(0x81000001),
				Name:   gotpm2.TPM2BName{Buffer: []byte("idevid")},
			}}, nil
		},
		rsaDecryptFn: func(gotpm2.TPMHandle, gotpm2.TPM2BName, []byte) ([]byte, error) {
			return []byte(secret), nil
		},
	}
	a.TPMConfig.IDevID = &xkmssdk.IDevIDConfig{}
	a.SecretsConfig.Encrypted = true
	reference := "idevid://Y2lwaGVydGV4dA=="
	a.SDNConfig.IPAM.Backend = reference

	var target sdn.ErrIPAMBackendUnknown
	if err := backendAttempt(a); !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend after the refused attempt = %q, want the reference %q", got, reference)
	}

	secret = "memory"
	if err := backendAttempt(a); err != nil {
		t.Fatalf("retry did not resolve the reference again: %v", err)
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("backend after the retry = %q, want memory", got)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend after the retry = %q, want the reference %q", got, reference)
	}
}

// A literal backend the operator configures after an attempt that resolved
// a file reference to the same name stands: the retry does not put the old
// reference back over it (#3385).
func TestInit_RetryKeepsLiteralBackendConfiguredSince(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	path := strings.TrimPrefix(a.SDNConfig.IPAM.Backend, "file://")
	stubStoresFn(t, nil)
	stopAtWebServices(a)

	_, err := a.Init(context.Background(), nil)
	var wsErr ErrWebServiceValidation
	if !errors.As(err, &wsErr) {
		t.Fatalf("want the first attempt past the backend check, stopped at ErrWebServiceValidation, got %v", err)
	}

	// The operator now names the backend directly; the old file says dht.
	a.SDNConfig.IPAM.Backend = "memory"
	if err := os.WriteFile(path, []byte("dht"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = a.Init(context.Background(), nil)
	if !errors.As(err, &wsErr) {
		t.Fatalf("retry did not keep the configured literal backend: want ErrWebServiceValidation, got %v", err)
	}
	if got := a.SDNConfig.IPAM.Backend; got != "memory" {
		t.Fatalf("config backend after the retry = %q, want memory", got)
	}
}

// The preflight takes a file reference in every spelling the file resolver
// accepts (its scheme is case-insensitive), not only "file://" (#3385).
func TestInit_PreflightAcceptsEveryFileSchemeSpelling(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	reference := "FILE://" + strings.TrimPrefix(a.SDNConfig.IPAM.Backend, "file://")
	a.SDNConfig.IPAM.Backend = reference
	stubStoresFn(t, nil)
	stopAtWebServices(a)

	_, err := a.Init(context.Background(), nil)
	var wsErr ErrWebServiceValidation
	if !errors.As(err, &wsErr) {
		t.Fatalf("want the attempt past the backend check, stopped at ErrWebServiceValidation, got %v", err)
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("backend = %q, want memory", got)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend = %q, want the reference %q", got, reference)
	}
}

// Secret resolution does not read the backend file again once the
// preflight accepted it: the file gone after the preflight does not stop
// Init (#3385).
func TestInit_SecretResolutionDoesNotRereadBackendFile(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	reference := a.SDNConfig.IPAM.Backend
	path := strings.TrimPrefix(reference, "file://")
	stubStoresFn(t, func(*App) {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
	})
	stopAtWebServices(a)

	_, err := a.Init(context.Background(), nil)
	var wsErr ErrWebServiceValidation
	if !errors.As(err, &wsErr) {
		t.Fatalf("secret resolution read the backend file again: want ErrWebServiceValidation, got %v", err)
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("backend = %q, want memory", got)
	}
	if got := a.SDNConfig.IPAM.Backend; got != reference {
		t.Fatalf("config backend = %q, want the reference %q", got, reference)
	}
}

// closableTPM is a mockTPM a refused Init attempt can close.
type closableTPM struct {
	*mockTPM
	closes int
}

func (c *closableTPM) Close() error {
	c.closes++
	return nil
}

// idevidTPM returns a TPM whose IDevID decrypts every secret to *secret.
func idevidTPM(secret *string) *closableTPM {
	return &closableTPM{mockTPM: &mockTPM{
		idevidAttrsFn: func() (*xkmssdk.KeyAttributes, error) {
			return &xkmssdk.KeyAttributes{TPMAttributes: &xkmssdk.TPMAttributes{
				Handle: gotpm2.TPMHandle(0x81000001),
				Name:   gotpm2.TPM2BName{Buffer: []byte("idevid")},
			}}, nil
		},
		rsaDecryptFn: func(gotpm2.TPMHandle, gotpm2.TPM2BName, []byte) ([]byte, error) {
			return []byte(*secret), nil
		},
	}}
}

// A refused Init attempt that opened the TPM (as the SO PIN handoff does)
// closes it, and the handoff is consumed: the retry opens the TPM again,
// so the idevid:// resolver registers and resolves the backend (#3385).
// Not parallel: it replaces initStoresFn and openTPMFn.
func TestInit_RetryReopensTPMForIDevIDResolver(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	a.Logger = logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard)
	a.TPMConfig.IDevID = &xkmssdk.IDevIDConfig{}
	a.SecretsConfig.Encrypted = true
	a.SDNConfig.IPAM.Backend = "idevid://Y2lwaGVydGV4dA=="
	stopAtWebServices(a)

	secret := "dht"
	first := idevidTPM(&secret)
	attempts := 0
	stubStoresFn(t, func(a *App) {
		attempts++
		if attempts == 1 {
			// The first attempt opens the TPM after the datastores, as
			// the SO PIN handoff does; the retry has no handoff left.
			a.TPM = first
		}
	})
	opens := 0
	original := openTPMFn
	openTPMFn = func(a *App, _ bool) error {
		opens++
		a.TPM = idevidTPM(&secret)
		return nil
	}
	t.Cleanup(func() { openTPMFn = original })

	_, err := a.Init(context.Background(), nil)
	var target sdn.ErrIPAMBackendUnknown
	if !errors.As(err, &target) || target.Backend != "dht" {
		t.Fatalf("want the first attempt refused with ErrIPAMBackendUnknown{dht}, got %v", err)
	}
	if first.closes != 1 || a.TPM != nil {
		t.Fatalf("the refused attempt did not close its TPM (closes %d)", first.closes)
	}

	secret = "memory"
	_, err = a.Init(context.Background(), nil)
	var wsErr ErrWebServiceValidation
	if !errors.As(err, &wsErr) {
		t.Fatalf("want the retry to resolve the idevid:// backend and stop at ErrWebServiceValidation, got %v", err)
	}
	if opens != 1 {
		t.Fatalf("the retry opened the TPM %d times, want 1", opens)
	}
	if got, _ := a.sdnIPAMBackend(); got != "memory" {
		t.Fatalf("backend after the retry = %q, want memory", got)
	}
}

// A backend given as a secret reference whose resolver SecretsConfig turns
// off is refused before the datastores open, as validateSDNBackend would
// refuse it after them. Not parallel: it replaces initStoresFn.
func TestInit_PreflightRefusesDisabledResolverScheme(t *testing.T) {
	for _, ref := range []string{
		"idevid://Y2lwaGVydGV4dA==",
		"dynamic://database-readonly/1h",
		"xkms://tpm2/ipam-backend",
		"file:///etc/ipam-backend",
	} {
		t.Run(strings.SplitN(ref, ":", 2)[0], func(t *testing.T) {
			a := secretsFileBackendApp(t, "memory")
			a.SecretsConfig.File = false
			a.SDNConfig.IPAM.Backend = ref
			factories := stubStoresFn(t, nil)

			_, err := a.Init(context.Background(), nil)
			var target sdn.ErrIPAMBackendUnknown
			if !errors.As(err, &target) || target.Backend != ref {
				t.Fatalf("want ErrIPAMBackendUnknown{%s}, got %v", ref, err)
			}
			if len(*factories) != 0 || a.daoFactory != nil || a.Storage != nil {
				t.Fatal("a datastore opened before the refused backend")
			}
		})
	}
}

// TestInit_PreflightRefusesUnusableResolver checks that an enabled resolver
// that cannot resolve the IPAM backend reference is refused before any
// datastore opens: idevid:// with no IDevID configured (getIDevIDDecrypter
// refuses it, so no idevid:// resolver registers), and xkms://, whose
// client adapter refuses every key.
func TestInit_PreflightRefusesUnusableResolver(t *testing.T) {
	for _, tc := range []struct {
		ref    string
		enable func(*SecretsConfig)
		want   error
	}{
		{"idevid://Y2lwaGVydGV4dA==", func(c *SecretsConfig) { c.Encrypted = true }, ErrIDevIDNotConfigured{}},
		{"xkms://tpm2/ipam-backend", func(c *SecretsConfig) { c.XKMS = true }, ErrXKMSNotAvailable{}},
	} {
		t.Run(strings.SplitN(tc.ref, ":", 2)[0], func(t *testing.T) {
			a := secretsFileBackendApp(t, "memory")
			tc.enable(a.SecretsConfig)
			a.SDNConfig.IPAM.Backend = tc.ref
			factories := stubStoresFn(t, nil)

			_, err := a.Init(context.Background(), nil)
			if !errors.Is(err, tc.want) {
				t.Fatalf("want %T, got %v", tc.want, err)
			}
			if len(*factories) != 0 || a.daoFactory != nil || a.Storage != nil {
				t.Fatal("a datastore opened before the unusable backend reference was refused")
			}
		})
	}
}

// errStopFailed is the shutdown failure stopFailingFactory reports.
var errStopFailed = errors.New("factory shutdown failed")

// stopFailingFactory is a lifecycleFactoryStub whose first failStops Stop
// calls fail and leave it started.
type stopFailingFactory struct {
	lifecycleFactoryStub
	failStops int
}

func (f *stopFailingFactory) Stop(ctx context.Context) error {
	if f.failStops > 0 {
		f.failStops--
		f.stops++
		return errStopFailed
	}
	return f.lifecycleFactoryStub.Stop(ctx)
}

// TestInit_RetryKeepsFactoryWhoseShutdownFailed checks that a refused
// attempt whose factory does not shut down keeps the factory attached and
// returns the shutdown error, that a retry opens no replacement while the
// factory still does not shut down, and that one opens once it has.
func TestInit_RetryKeepsFactoryWhoseShutdownFailed(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	missing := "file://" + t.TempDir() + "/missing"
	first := &stopFailingFactory{failStops: 2}
	var opened []datastore.Factory
	original := initStoresFn
	initStoresFn = func(a *App) error {
		if a.daoFactory == nil {
			var factory datastore.Factory = &lifecycleFactoryStub{}
			if len(opened) == 0 {
				factory = first
			}
			opened = append(opened, factory)
			a.daoFactory = factory
			if err := factory.(datastore.LifecycleFactory).Start(context.Background()); err != nil {
				return err
			}
		}
		if a.Storage == nil {
			a.Storage = &objectStorageStub{}
		}
		// Secret resolution cannot read this field: the attempt is refused
		// after the datastores opened.
		a.Hostname = missing
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })
	initAgain := func() error {
		a.Hostname = "node-1"
		_, err := a.Init(context.Background(), nil)
		return err
	}

	err := initAgain()
	if !errors.Is(err, errStopFailed) || !strings.Contains(err.Error(), "bootstrap secret resolution") {
		t.Fatalf("want the refusal joined with the shutdown error, got %v", err)
	}
	if a.daoFactory != first || a.Storage == nil {
		t.Fatal("the refused attempt dropped a factory that did not shut down")
	}

	err = initAgain()
	if !errors.Is(err, errStopFailed) || strings.Contains(err.Error(), "bootstrap secret resolution") {
		t.Fatalf("want the retry refused on the held factory before secret resolution, got %v", err)
	}
	if len(opened) != 1 || a.daoFactory != first {
		t.Fatalf("the retry opened a replacement while the factory was held (%d opened)", len(opened))
	}

	err = initAgain()
	if errors.Is(err, errStopFailed) || err == nil {
		t.Fatalf("want the retry past the released factory, got %v", err)
	}
	if first.IsStarted() || len(opened) != 2 {
		t.Fatalf("the retry did not release the held factory and open its own (%d opened)", len(opened))
	}
}

// halfStoppedFactory is a lifecycle factory whose Stop, like the QuicBaaS
// factory's, stops its storage, so it reports itself not started, before a
// shutdown that fails for the first failStops calls.
type halfStoppedFactory struct {
	lifecycleFactoryStub
	failStops int
}

func (f *halfStoppedFactory) Stop(ctx context.Context) error {
	if f.failStops > 0 {
		f.failStops--
		f.started = false
		f.stops++
		return errStopFailed
	}
	return f.lifecycleFactoryStub.Stop(ctx)
}

// TestInit_RetryStopsHeldFactoryReportingNotStarted checks that a retry
// stops a held factory whose failed shutdown left it reporting itself not
// started: the retry is refused while that shutdown still fails and opens
// no replacement beside it, and proceeds once the shutdown succeeds.
func TestInit_RetryStopsHeldFactoryReportingNotStarted(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	missing := "file://" + t.TempDir() + "/missing"
	first := &halfStoppedFactory{failStops: 2}
	var opened []datastore.Factory
	original := initStoresFn
	initStoresFn = func(a *App) error {
		if a.daoFactory == nil {
			var factory datastore.Factory = &lifecycleFactoryStub{}
			if len(opened) == 0 {
				factory = first
			}
			opened = append(opened, factory)
			a.daoFactory = factory
			if err := factory.(datastore.LifecycleFactory).Start(context.Background()); err != nil {
				return err
			}
		}
		if a.Storage == nil {
			a.Storage = &objectStorageStub{}
		}
		// Secret resolution cannot read this field: the attempt is refused
		// after the datastores opened.
		a.Hostname = missing
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })
	initAgain := func() error {
		a.Hostname = "node-1"
		_, err := a.Init(context.Background(), nil)
		return err
	}

	err := initAgain()
	if !errors.Is(err, errStopFailed) || a.daoFactory != first {
		t.Fatalf("want the refused attempt to hold its factory, got %v", err)
	}
	if first.IsStarted() {
		t.Fatal("the stub did not report itself stopped after its failed shutdown")
	}

	err = initAgain()
	if !errors.Is(err, errStopFailed) || strings.Contains(err.Error(), "bootstrap secret resolution") {
		t.Fatalf("want the retry refused on the held factory's shutdown, got %v", err)
	}
	if first.stops != 2 || len(opened) != 1 || a.daoFactory != first {
		t.Fatalf("the retry did not stop the held factory or opened a replacement (%d stops, %d opened)",
			first.stops, len(opened))
	}

	err = initAgain()
	if errors.Is(err, errStopFailed) || err == nil {
		t.Fatalf("want the retry past the released factory, got %v", err)
	}
	if first.stops != 3 || len(opened) != 2 {
		t.Fatalf("the retry did not release the held factory and open its own (%d stops, %d opened)",
			first.stops, len(opened))
	}
}

// failingCloseTPM is a closableTPM whose Close fails.
type failingCloseTPM struct {
	closableTPM
}

func (c *failingCloseTPM) Close() error {
	c.closes++
	return errStopFailed
}

// TestAbandonStores_KeepsTPMWhoseCloseFailed checks that a TPM the attempt
// opened and could not close stays attached and is closed again on release.
func TestAbandonStores_KeepsTPMWhoseCloseFailed(t *testing.T) {
	tpm := &failingCloseTPM{closableTPM{mockTPM: &mockTPM{}}}
	a := &App{TPM: tpm}
	if err := a.abandonStores(context.Background(), false, false, true); !errors.Is(err, errStopFailed) {
		t.Fatalf("want the close error, got %v", err)
	}
	if a.TPM != tpm || a.reopenTPM {
		t.Fatal("a TPM that did not close was dropped")
	}
	if err := a.releaseHeldStores(context.Background()); !errors.Is(err, errStopFailed) || tpm.closes != 2 {
		t.Fatalf("release did not close the held TPM again (closes %d): %v", tpm.closes, err)
	}
}

// TestCloseTPM_DropsPlatformKeyStoreWithTheTPM checks that the platform
// keystore built on a TPM is detached when that TPM is closed, by a detached
// factory's storage client or by an abandoned attempt, so the next Init
// builds a keystore on the reopened TPM instead of keeping the closed one;
// and that a TPM that did not close keeps its keystore (#3556).
func TestCloseTPM_DropsPlatformKeyStoreWithTheTPM(t *testing.T) {
	staleKS := struct{ xkmssdk.PlatformKeyStorer }{}

	t.Run("detached storage client", func(t *testing.T) {
		tpm := &closeCountingTPM{}
		a := &App{TPM: tpm, PlatformKS: staleKS, storageFromFactory: true, tpmOnStorage: true}
		if err := a.detachFactory(false); err != nil {
			t.Fatal(err)
		}
		if tpm.closes != 1 || a.TPM != nil || a.PlatformKS != nil || !a.reopenTPM {
			t.Fatalf("the keystore on the closed TPM stayed attached (closes %d)", tpm.closes)
		}
	})

	t.Run("abandoned attempt", func(t *testing.T) {
		tpm := &closeCountingTPM{}
		a := &App{TPM: tpm, PlatformKS: staleKS}
		if err := a.abandonStores(context.Background(), false, false, true); err != nil {
			t.Fatal(err)
		}
		if tpm.closes != 1 || a.TPM != nil || a.PlatformKS != nil {
			t.Fatalf("the keystore on the closed TPM stayed attached (closes %d)", tpm.closes)
		}
	})

	t.Run("TPM that did not close", func(t *testing.T) {
		tpm := &failingCloseTPM{closableTPM{mockTPM: &mockTPM{}}}
		a := &App{TPM: tpm, PlatformKS: staleKS, storageFromFactory: true, tpmOnStorage: true}
		if err := a.detachFactory(false); !errors.Is(err, errStopFailed) {
			t.Fatalf("want the close error, got %v", err)
		}
		if a.TPM != tpm || a.PlatformKS != staleKS || !a.heldStores.tpm {
			t.Fatal("a TPM that did not close lost its keystore or was not held")
		}
	})
}

// sealRefusingClosedTPM is a TPM that refuses to seal once it is closed. Its
// Close leaves the TPM it wraps open, for the TPM the next Init opens.
type sealRefusingClosedTPM struct {
	xkmssdk.TrustedPlatformModule
	closed bool
}

func (c *sealRefusingClosedTPM) Close() error {
	c.closed = true
	return nil
}

func (c *sealRefusingClosedTPM) Seal(ctx context.Context, data []byte, opts *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	if c.closed {
		return nil, xkmssdk.ErrTPMNotInitialized
	}
	return c.TrustedPlatformModule.Seal(ctx, data, opts)
}

// TestInitXKMSService_ReopensTPM2BackendOnNewTPM checks that the "tpm2"
// backend of an initialized key service moves to the TPM a new Init opened
// after the one it was built on was closed, also for a caller that took the
// backend before, and that the software backend, which the embedded server
// uses, stays the same and open (#3556).
func TestInitXKMSService_ReopensTPM2BackendOnNewTPM(t *testing.T) {
	ctx := context.Background()
	a := newCAHarness(t)
	reopened := a.TPM
	t.Cleanup(func() { a.TPM = reopened; restoreXKMSService(t) })
	first := &sealRefusingClosedTPM{TrustedPlatformModule: reopened}
	a.TPM = first
	xkmssdk.ServiceReset()
	software, err := a.initXKMSService(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tpm2, err := xkmssdk.ServiceGetBackend("tpm2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tpm2.Seal(ctx, []byte("before"), nil); err != nil {
		t.Fatalf("seal on the first TPM: %v", err)
	}
	attrs := &xkmssdk.KeyAttributes{
		CN:            "kept-software-key",
		KeyType:       xkmssdk.KeyTypeSigning,
		StoreType:     xkmssdk.StoreSoftware,
		KeyAlgorithm:  x509.ECDSA,
		ECCAttributes: &xkmssdk.ECCAttributes{Curve: elliptic.P256()},
	}
	if _, err := software.GenerateECDSA(ctx, attrs); err != nil {
		t.Fatal(err)
	}

	if err := a.closeTPM(); err != nil {
		t.Fatal(err)
	}
	if _, err := tpm2.Seal(ctx, []byte("closed"), nil); !errors.Is(err, xkmssdk.ErrTPMNotInitialized) {
		t.Fatalf("want the closed TPM to refuse, got %v", err)
	}

	// As the next Init does: a TPM, a platform keystore on it, the service.
	a.TPM = reopened
	so, user, err := a.ParsePINs([]byte(harnessSOPIN), []byte("123456"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.InitPlatformKeyStore(so, user); err != nil {
		t.Fatal(err)
	}
	// An Init that loads no CA, or finds one published, ends here (#3668).
	if _, err := tpm2.Seal(ctx, []byte("keystore ready"), nil); err != nil {
		t.Fatalf("the tpm2 backend stayed on the closed TPM once the platform keystore was ready: %v", err)
	}
	again, err := a.initXKMSService(t.TempDir(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if again != software {
		t.Fatal("the software backend was replaced")
	}
	if _, err := software.GetKey(ctx, attrs); err != nil {
		t.Fatalf("the software backend lost its key: %v", err)
	}
	if _, err := tpm2.Seal(ctx, []byte("after"), nil); err != nil {
		t.Fatalf("the tpm2 backend stayed on the closed TPM: %v", err)
	}
}

// daneTestZone is the zone each service of danePublishService stores.
const daneTestZone = "example.com."

// danePublishService builds a DNS service on a store of its own that holds
// daneTestZone.
func danePublishService(t *testing.T, logger *logging.Logger) *dns.Service {
	t.Helper()
	storage := quicbaas.NewMockStorage()
	if err := storage.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	svc, err := dns.NewService(&dns.Params{
		TenantID:  "platform",
		Config:    &dns.Config{Logger: logger},
		Datastore: dns.NewDatastore(storage, logger),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.CreateZone(context.Background(), daneTestZone); err != nil {
		t.Fatal(err)
	}
	return svc
}

// storedTLSARecords returns the number of TLSA records svc stores in
// daneTestZone.
func storedTLSARecords(t *testing.T, svc *dns.Service) int {
	t.Helper()
	zone, err := svc.Zone(context.Background(), daneTestZone)
	if err != nil {
		t.Fatal(err)
	}
	return len(zone.RecordSet.TLSARecords)
}

// TestDetachFactory_DropsDANEPublisherWithDNSService checks that the cached
// DANE publisher is detached with the DNS service it writes through, so a
// publish after a detach and a new Init reaches the new DNS service instead
// of the stopped one (#3556).
func TestDetachFactory_DropsDANEPublisherWithDNSService(t *testing.T) {
	logger := logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard)
	stale := danePublishService(t, logger)
	fresh := danePublishService(t, logger)
	a := &App{
		Logger:     logger,
		DNSConfig:  &dns.Config{DANE: &dns.DANEConfig{Enabled: true}},
		DNSService: stale,
	}
	first := a.ensureDANEPublisher()

	if err := a.detachFactory(false); err != nil {
		t.Fatal(err)
	}
	// As the next Init does: a new DNS service on the new factory.
	a.DNSService = fresh
	publisher := a.ensureDANEPublisher()
	if publisher == first {
		t.Fatal("the DANE publisher on the stopped DNS service was kept")
	}
	records := []*entities.TLSARecord{{
		Name: "_443._tcp.host.example.com.", Usage: 3, Selector: 1, MatchingType: 1,
		Data: strings.Repeat("ab", 32), TTL: 300,
	}}
	if err := publisher.PublishRecords(context.Background(), "missing.example.", records); err == nil {
		t.Fatal("want the publish refused on the missing zone")
	}
	if err := publisher.PublishRecords(context.Background(), daneTestZone, records); err != nil {
		t.Fatal(err)
	}
	if got, old := storedTLSARecords(t, fresh), storedTLSARecords(t, stale); got != 1 || old != 0 {
		t.Fatalf("the publish did not reach the new DNS service only (new %d, stopped %d records)", got, old)
	}
}

// flakyCloseTPM is a TPM whose first failCloses Close calls fail.
type flakyCloseTPM struct {
	xkmssdk.TrustedPlatformModule
	failCloses, closes int
}

func (c *flakyCloseTPM) Close() error {
	c.closes++
	if c.closes <= c.failCloses {
		return errStopFailed
	}
	return nil
}

// TestClose_RepeatClosesHeldTPM checks that a repeated Close, with no factory
// left, closes again a TPM held because its close failed: it reports the
// error while the close fails, nil once it closed, and does not close it a
// second time after that (#3556).
func TestClose_RepeatClosesHeldTPM(t *testing.T) {
	tpm := &flakyCloseTPM{failCloses: 2}
	a := &App{Logger: logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard), TPM: tpm}
	a.heldStores.tpm = true

	for i := 1; i <= 2; i++ {
		if err := a.Close(context.Background()); !errors.Is(err, errStopFailed) {
			t.Fatalf("Close %d: want the TPM's close error, got %v", i, err)
		}
		if tpm.closes != i || a.TPM != tpm || !a.heldStores.tpm {
			t.Fatalf("Close %d did not try the held TPM again or dropped it (closes %d)", i, tpm.closes)
		}
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatalf("the Close on which the TPM closed failed: %v", err)
	}
	if tpm.closes != 3 || a.TPM != nil || a.heldStores.anyHeld() || !a.reopenTPM {
		t.Fatalf("the closed TPM stayed attached or held (closes %d)", tpm.closes)
	}
	if err := a.Close(context.Background()); err != nil || tpm.closes != 3 {
		t.Fatalf("a Close after the TPM closed closed it again (closes %d): %v", tpm.closes, err)
	}
}

// TestClose_RepeatStopsFactoryWhoseShutdownFailed checks that Close stays
// idempotent without hiding a failed datastore shutdown: the factory's
// failed Stop leaves it reporting itself not started, and a repeat Close
// stops it again instead of skipping it; a Close after the shutdown
// succeeded stops nothing (#3430).
func TestClose_RepeatStopsFactoryWhoseShutdownFailed(t *testing.T) {
	factory := &halfStoppedFactory{failStops: 1}
	factory.started = true
	a := &App{Logger: logging.DefaultLogger(), daoFactory: factory}

	if err := a.Close(context.Background()); !errors.Is(err, errStopFailed) {
		t.Fatalf("want the shutdown error, got %v", err)
	}
	if err := a.Close(context.Background()); err != nil || factory.stops != 2 {
		t.Fatalf("repeat Close skipped the failed shutdown (stops %d): %v", factory.stops, err)
	}
	if err := a.Close(context.Background()); err != nil || factory.stops != 2 {
		t.Fatalf("Close after a full shutdown stopped the factory again (stops %d): %v", factory.stops, err)
	}
}

// TestHoldFailedFactory_KeepsFactoryUntilItStops checks a factory whose
// Start failed and whose shutdown of what it started failed too: the
// error is returned with the start error, not discarded, and the factory
// stays attached and held, so the next Init attempt shuts it down again
// before opening a replacement, refused while it cannot (#3427).
func TestHoldFailedFactory_KeepsFactoryUntilItStops(t *testing.T) {
	ctx := context.Background()
	startErr := errors.New("client refused the embedded service")
	factory := &halfStoppedFactory{failStops: 2}
	a := &App{Logger: logging.DefaultLogger()}

	err := a.holdFailedFactory(factory, startErr)
	if !errors.Is(err, startErr) || !errors.Is(err, errStopFailed) {
		t.Fatalf("want the start error joined with the shutdown error, got %v", err)
	}
	if a.daoFactory != factory || !a.heldStores.factory {
		t.Fatal("a factory whose shutdown failed was dropped")
	}

	if err := a.releaseHeldStores(ctx); !errors.Is(err, errStopFailed) || factory.stops != 2 {
		t.Fatalf("the next attempt did not stop the held factory again (stops %d): %v", factory.stops, err)
	}
	if a.daoFactory != factory {
		t.Fatal("the next attempt dropped the factory while its shutdown still failed")
	}
	if err := a.releaseHeldStores(ctx); err != nil || factory.stops != 3 {
		t.Fatalf("the held factory was not released once it stopped (stops %d): %v", factory.stops, err)
	}
	if a.daoFactory != nil || a.heldStores.anyHeld() {
		t.Fatal("a factory that stopped is still attached or held")
	}

	// A factory whose shutdown succeeds is neither attached nor held.
	b := &App{Logger: logging.DefaultLogger()}
	stopped := &lifecycleFactoryStub{}
	if err := b.holdFailedFactory(stopped, startErr); !errors.Is(err, startErr) || errors.Is(err, errStopFailed) {
		t.Fatalf("want only the start error, got %v", err)
	}
	if b.daoFactory != nil || b.heldStores.anyHeld() || stopped.stops != 1 {
		t.Fatalf("a factory that stopped was kept (stops %d)", stopped.stops)
	}
}

// errStartFailed is the start failure startFailingFactory reports.
var errStartFailed = errors.New("factory start failed")

// startFailingFactory is a stopFailingFactory whose Start fails, as a
// QuicBaaS factory's does when its client refuses the embedded service.
type startFailingFactory struct {
	stopFailingFactory
}

func (f *startFailingFactory) Start(context.Context) error { return errStartFailed }

// TestInit_AfterCloseReleasesFactoryHeldByFailedStart checks the sequence
// failed Init, successful Close, then Init: the first attempt's factory
// failed to start and to shut down, so it is held; once Close stops it, it
// is detached, and the next Init starts a new factory instead of reusing the
// closed one (#3466).
func TestInit_AfterCloseReleasesFactoryHeldByFailedStart(t *testing.T) {
	a := secretsFileBackendApp(t, "memory")
	missing := "file://" + t.TempDir() + "/missing"
	first := &startFailingFactory{stopFailingFactory{failStops: 1}}
	var opened []datastore.LifecycleFactory
	original := initStoresFn
	initStoresFn = func(a *App) error {
		if a.daoFactory == nil {
			var factory datastore.LifecycleFactory = &lifecycleFactoryStub{}
			if len(opened) == 0 {
				factory = first
			}
			opened = append(opened, factory)
			// As initStores does: a factory whose Start failed is
			// attached only while its shutdown fails.
			if err := factory.Start(context.Background()); err != nil {
				return a.holdFailedFactory(factory, err)
			}
			a.daoFactory = factory
		}
		if a.Storage == nil {
			a.Storage = &objectStorageStub{}
		}
		a.Hostname = missing
		return nil
	}
	t.Cleanup(func() { initStoresFn = original })
	initAgain := func() error {
		a.Hostname = "node-1"
		_, err := a.Init(context.Background(), nil)
		return err
	}

	err := initAgain()
	if !errors.Is(err, errStartFailed) || !errors.Is(err, errStopFailed) {
		t.Fatalf("want the start error joined with the shutdown error, got %v", err)
	}
	if a.daoFactory != first || !a.heldStores.factory {
		t.Fatal("a factory whose shutdown failed was dropped")
	}

	if err := a.Close(context.Background()); err != nil || first.stops != 2 {
		t.Fatalf("Close did not stop the held factory (stops %d): %v", first.stops, err)
	}
	if a.daoFactory != nil || a.heldStores.anyHeld() {
		t.Fatal("Close stopped the held factory but left it attached")
	}

	err = initAgain()
	if err == nil || errors.Is(err, errStartFailed) || !strings.Contains(err.Error(), "bootstrap secret resolution") {
		t.Fatalf("want the retry past the datastores, got %v", err)
	}
	if len(opened) != 2 || opened[1] == datastore.LifecycleFactory(first) {
		t.Fatalf("the retry reused the closed factory instead of starting its own (%d opened)", len(opened))
	}
	if first.stops != 2 {
		t.Fatalf("the retry stopped the closed factory again (stops %d)", first.stops)
	}
}

// fakeStoresFactory makes initStores build its factories with newFactory
// and obtain each factory's object storage client as a new
// objectStorageStub, so a test drives initStores' own acquisition and
// ownership tracking with no QuicBaaS server. built runs on each factory
// built. It returns the factories built and the clients obtained.
func fakeStoresFactory(t *testing.T, newFactory func() datastore.LifecycleFactory, built func(a *App)) (*[]datastore.LifecycleFactory, *[]*objectStorageStub) {
	t.Helper()
	var factories []datastore.LifecycleFactory
	var storages []*objectStorageStub
	origFactory, origStorage := newStoresFactoryFn, factoryObjectStorageFn
	newStoresFactoryFn = func(a *App) (datastore.LifecycleFactory, error) {
		factory := newFactory()
		factories = append(factories, factory)
		if built != nil {
			built(a)
		}
		return factory, nil
	}
	factoryObjectStorageFn = func(a *App) (objectstorage.Client, error) {
		if a.daoFactory != factories[len(factories)-1] {
			t.Fatalf("the object storage client was not obtained from the factory just started (%T)", a.daoFactory)
		}
		storage := &objectStorageStub{}
		storages = append(storages, storage)
		return storage, nil
	}
	t.Cleanup(func() { newStoresFactoryFn, factoryObjectStorageFn = origFactory, origStorage })
	return &factories, &storages
}

// storesApp is a secretsFileBackendApp whose datastores initStores opens
// itself, on fakeStoresFactory's factories: the first is first, the rest
// lifecycleFactoryStubs. Each factory built points the hostname at a
// missing secret, so an Init stops at secret resolution, after the stores.
func storesApp(t *testing.T, first datastore.LifecycleFactory) (*App, *[]datastore.LifecycleFactory, *[]*objectStorageStub) {
	t.Helper()
	a := secretsFileBackendApp(t, "memory")
	a.Logger = logging.NewLoggerWithFormat(slog.LevelDebug, logging.FormatJSON, io.Discard)
	a.QuicBaaSConfig = quicbaas.MemoryTestConfig(t)
	missing := "file://" + t.TempDir() + "/missing"
	firstBuilt := false
	factories, storages := fakeStoresFactory(t, func() datastore.LifecycleFactory {
		if !firstBuilt {
			firstBuilt = true
			return first
		}
		return &lifecycleFactoryStub{}
	}, func(a *App) { a.Hostname = missing })
	return a, factories, storages
}

// TestInit_AfterFailedCloseObtainsNewStorageClient checks the sequence
// failed Close, then Init: the object storage client came from the factory
// whose shutdown failed, so it is held with it, and when the next Init
// releases that factory it drops the client too and obtains a new one from
// the replacement factory, instead of building the object and certificate
// stores over the stopped factory's client (#3466). A client supplied
// independently of the factory is not the factory's: it stays attached and
// serves the replacement. Both run initStores' own acquisition (#3481).
func TestInit_AfterFailedCloseObtainsNewStorageClient(t *testing.T) {
	t.Run("storage from the factory", func(t *testing.T) {
		first := &stopFailingFactory{failStops: 1}
		a, factories, storages := storesApp(t, first)
		if err := a.initStores(); err != nil {
			t.Fatal(err)
		}
		if a.daoFactory != datastore.Factory(first) || len(*storages) != 1 || a.Storage != objectstorage.Client((*storages)[0]) {
			t.Fatal("initStores did not attach the factory's object storage client")
		}
		stale := (*storages)[0]
		*factories, *storages = nil, nil
		opened := factories

		if err := a.Close(context.Background()); !errors.Is(err, errStopFailed) {
			t.Fatalf("want the shutdown error, got %v", err)
		}
		if !a.heldStores.factory || !a.heldStores.storage {
			t.Fatalf("a failed Close did not hold the factory with its storage client (held %+v)", a.heldStores)
		}

		a.Hostname = "node-1"
		_, err := a.Init(context.Background(), nil)
		if err == nil || !strings.Contains(err.Error(), "bootstrap secret resolution") {
			t.Fatalf("want the attempt past the datastores, got %v", err)
		}
		if first.stops != 2 || len(*opened) != 1 {
			t.Fatalf("the attempt did not release the held factory and start its own (stops %d, %d opened)", first.stops, len(*opened))
		}
		if len(*storages) != 1 || (*storages)[0] == stale {
			t.Fatal("the replacement factory was served by the stopped factory's storage client")
		}
	})

	t.Run("storage supplied independently", func(t *testing.T) {
		first := &stopFailingFactory{failStops: 1}
		a, factories, storages := storesApp(t, first)
		supplied := &objectStorageStub{}
		a.Storage = supplied
		if err := a.initStores(); err != nil {
			t.Fatal(err)
		}
		if a.storageFromFactory || len(*storages) != 0 {
			t.Fatal("a supplied storage client was recorded as the factory's")
		}

		if err := a.Close(context.Background()); !errors.Is(err, errStopFailed) {
			t.Fatalf("want the shutdown error, got %v", err)
		}
		if !a.heldStores.factory || a.heldStores.storage {
			t.Fatalf("a failed Close held a supplied storage client with the factory (held %+v)", a.heldStores)
		}

		a.Hostname = "node-1"
		_, err := a.Init(context.Background(), nil)
		if err == nil || !strings.Contains(err.Error(), "bootstrap secret resolution") {
			t.Fatalf("want the attempt past the datastores, got %v", err)
		}
		if first.stops != 2 || len(*factories) != 2 {
			t.Fatalf("the attempt did not release the held factory and start its own (stops %d, %d built)", first.stops, len(*factories))
		}
		if a.Storage != objectstorage.Client(supplied) || len(*storages) != 0 {
			t.Fatal("the supplied storage client was dropped with the factory")
		}
	})
}

// TestInit_AfterRecoveredCloseNothingReachesStoppedFactory checks the
// sequence failed Close, successful Close, new datastores: everything built
// from the stopped factory or its storage client is detached with it, so the
// service registry, the operating tenant adoption, the object store and the
// TPM's blob and certificate stores are built again on the replacement
// factory and its client instead of serving the stopped one (#3481).
func TestInit_AfterRecoveredCloseNothingReachesStoppedFactory(t *testing.T) {
	first := &stopFailingFactory{failStops: 1}
	a, factories, storages := storesApp(t, first)
	if err := a.initStores(); err != nil {
		t.Fatal(err)
	}
	staleRegistry := &service.Registry{}
	staleObjects := a.ObjectStore
	a.serviceRegistry, a.tenantAdopted, a.DNSService = staleRegistry, true, &dns.Service{}
	// As OpenTPM does: the TPM's blob and certificate stores sit on the
	// factory's storage client.
	staleTPM := &closeCountingTPM{}
	a.TPM, a.Random, a.TPMCertStore = staleTPM, staleTPM, struct{ xkmssdk.TPMCertificateStorer }{}
	a.tpmOnStorage = true

	if err := a.Close(context.Background()); !errors.Is(err, errStopFailed) {
		t.Fatalf("want the shutdown error, got %v", err)
	}
	if a.serviceRegistry != staleRegistry || a.TPM == nil {
		t.Fatal("a factory whose shutdown failed lost the handles built on it")
	}
	if err := a.Close(context.Background()); err != nil {
		t.Fatalf("the recovering Close failed: %v", err)
	}
	if a.serviceRegistry != nil || a.DNSService != nil || a.tenantAdopted || a.ObjectStore != nil || a.ManagedCertStore != nil {
		t.Fatal("the recovered factory was detached, but handles built from it stayed attached")
	}
	if staleTPM.closes != 1 || a.TPM != nil || a.TPMCertStore != nil || a.Random != nil || !a.reopenTPM {
		t.Fatalf("the TPM on the stopped factory's storage client stayed attached (closes %d)", staleTPM.closes)
	}

	if err := a.initStores(); err != nil {
		t.Fatal(err)
	}
	if len(*factories) != 2 || a.daoFactory != datastore.Factory((*factories)[1]) || a.Storage != objectstorage.Client((*storages)[1]) {
		t.Fatal("the new datastores did not attach the replacement factory and its client")
	}
	if a.ObjectStore == nil || a.ObjectStore == staleObjects {
		t.Fatal("the object store was not rebuilt on the replacement factory's client")
	}
	_, err := a.ServiceRegistry()
	if err == nil || !strings.Contains(err.Error(), "lifecycleFactoryStub") {
		t.Fatalf("ServiceRegistry did not build on the replacement factory: %v", err)
	}

	var openedOn objectstorage.Client
	original := openTPMFn
	openTPMFn = func(a *App, _ bool) error {
		openedOn = a.Storage
		a.TPM = &closeCountingTPM{}
		return nil
	}
	t.Cleanup(func() { openTPMFn = original })
	if err := a.reopenRefusedAttemptTPM(); err != nil {
		t.Fatal(err)
	}
	if openedOn != objectstorage.Client((*storages)[1]) {
		t.Fatal("the TPM was not opened again on the replacement factory's storage client")
	}
}
