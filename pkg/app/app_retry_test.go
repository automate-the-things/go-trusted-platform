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
	"os"
	"strings"
	"testing"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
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
	// The file goes away after the preflight read it: secret resolution
	// cannot read it again.
	factories := stubStoresFn(t, func(*App) {
		if err := os.Remove(path); err != nil {
			t.Error(err)
		}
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
