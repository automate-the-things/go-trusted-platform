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
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"

	gotpm2 "github.com/google/go-tpm/tpm2"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn"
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
