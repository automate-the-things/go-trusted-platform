// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL v3) - see LICENSE file
// 2. Commercial License - contact licensing@automatethethings.com
//
// See the LICENSE file for full license terms.

package app

import (
	"context"
	"errors"
	"io"
	"strconv"
	"strings"

	xkmsstorage "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/storage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/object"
)

// errCARevocationStoreUnavailable refuses the CA when platformd has no
// QuicBaaS SDK client to keep its revocations in. go-xkms requires a durable,
// replicated revocation store and has no in-memory fallback, so neither has
// platformd.
type errCARevocationStoreUnavailable struct{}

func (errCARevocationStoreUnavailable) Error() string {
	return "ca: revocation store unavailable: QuicBaaS SDK client not initialized"
}

// errCARevocationCommonName refuses a CA whose root has no usable common
// name: the revocations are kept per root CN, so CAs with none would share
// one namespace, and a slash would reach into another CA's.
type errCARevocationCommonName struct {
	CommonName string
}

func (e errCARevocationCommonName) Error() string {
	return "ca: revocation store: the root CA common name " + strconv.Quote(e.CommonName) +
		" must be set and must not contain a slash"
}

// errCARevocationMigration refuses the CA when revocations recorded before
// the ParameterStore held them cannot be carried over: serving without them
// would accept revoked certificates.
type errCARevocationMigration struct {
	CommonName string
	Err        error
}

func (e *errCARevocationMigration) Error() string {
	return "ca: carry over the revocations of " + strconv.Quote(e.CommonName) + ": " + e.Err.Error()
}

func (e *errCARevocationMigration) Unwrap() error { return e.Err }

// caRevocationStore answers the store the platform CA persists its
// revocations and CRLs in: the Raft-replicated QuicBaaS ParameterStore,
// namespaced under the root CA CN so two CAs sharing the store never read
// each other's revocations. ParameterStore paths are absolute, so the
// prefix starts with a slash.
func (app *App) caRevocationStore() (xkmsstorage.Backend, error) {
	dbFactory, ok := app.daoFactory.(*quicbaas.Factory)
	if !ok || dbFactory == nil || dbFactory.SDKClient() == nil {
		return nil, errCARevocationStoreUnavailable{}
	}
	cn := ""
	if len(app.CAConfig.Identity) > 0 {
		cn = app.CAConfig.Identity[0].Subject.CommonName
	}
	if strings.TrimSpace(cn) == "" || strings.Contains(cn, "/") {
		return nil, errCARevocationCommonName{CommonName: cn}
	}
	backend, err := quicbaas.NewPinStoreBackend(dbFactory.SDKClient())
	if err != nil {
		return nil, err
	}
	return &prefixedBackend{inner: backend, prefix: "/ca/" + cn + "/revocations/"}, nil
}

// migratedCARevocationStore answers the CA's revocation store with every
// revocation and CRL the CAs recorded before go-xkms v0.49 carried over. Until
// then each CA kept them in its own object store; both CAs now share the one
// revocation store. It runs before the CA is built, on every start: records
// already in the store are kept, so a second run changes nothing, and what a
// node of the earlier version recorded during a rolling upgrade is picked up
// by the next start.
func (app *App) migratedCARevocationStore(ctx context.Context, stores *CAStoreFactory) (xkmsstorage.Backend, error) {
	store, err := app.caRevocationStore()
	if err != nil {
		return nil, err
	}
	for i := range app.CAConfig.Identity {
		cn := app.CAConfig.Identity[i].Subject.CommonName
		objects, err := stores.CreateObjectStore(cn)
		if err != nil {
			return nil, &errCARevocationMigration{CommonName: cn, Err: err}
		}
		legacy, ok := objects.(legacyRevocations)
		if !ok {
			return nil, &errCARevocationMigration{CommonName: cn, Err: &MessageError{Msg: "its object store cannot list its keys"}}
		}
		carried, err := migrateCARevocations(ctx, legacy, store)
		if err != nil {
			return nil, &errCARevocationMigration{CommonName: cn, Err: err}
		}
		if carried > 0 {
			app.Logger.Info("CA revocation records carried over to the revocation store",
				"cn", cn, "records", carried)
		}
	}
	return store, nil
}

// legacyRevocations is the object store a CA kept its revocations in.
type legacyRevocations interface {
	ListKeys(ctx context.Context, prefix string) ([]string, error)
	GetWithContext(ctx context.Context, key string) (io.ReadCloser, error)
}

var _ legacyRevocations = (*object.ObjStoreAdapter)(nil)

// caRevocationPrefixes are the keys go-xkms keeps revocation records and CRLs
// under. The CRL is carried too: it holds the last CRL number, and relying
// parties refuse a CRL whose number goes back.
var caRevocationPrefixes = []string{"revocations/", "crl/"}

// migrateCARevocations copies the records of from that to does not hold, as
// they are (the format did not change), and answers how many it copied.
func migrateCARevocations(ctx context.Context, from legacyRevocations, to xkmsstorage.Backend) (int, error) {
	carried := 0
	for _, prefix := range caRevocationPrefixes {
		keys, err := from.ListKeys(ctx, prefix)
		if err != nil {
			return carried, err
		}
		if len(keys) == 0 {
			continue
		}
		present, err := to.List(ctx, prefix)
		if err != nil {
			return carried, err
		}
		held := make(map[string]struct{}, len(present))
		for _, key := range present {
			held[key] = struct{}{}
		}
		for _, key := range keys {
			if _, ok := held[key]; ok {
				continue
			}
			record, err := readLegacyRevocation(ctx, from, key)
			if err != nil {
				return carried, err
			}
			stored, err := to.PutIfAbsent(ctx, key, record)
			if err != nil {
				return carried, err
			}
			if stored {
				carried++
			}
		}
	}
	return carried, nil
}

// readLegacyRevocation reads one record of a CA's object store.
func readLegacyRevocation(ctx context.Context, from legacyRevocations, key string) (record []byte, err error) {
	r, err := from.GetWithContext(ctx, key)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, r.Close()) }()
	return io.ReadAll(r)
}

// prefixedBackend namespaces every key of inner under prefix and strips it
// again from the keys List and Scan answer.
type prefixedBackend struct {
	inner  xkmsstorage.Backend
	prefix string
}

var _ xkmsstorage.Backend = (*prefixedBackend)(nil)

func (b *prefixedBackend) Get(ctx context.Context, key string) ([]byte, error) {
	return b.inner.Get(ctx, b.prefix+key)
}

func (b *prefixedBackend) Put(ctx context.Context, key string, value []byte) error {
	return b.inner.Put(ctx, b.prefix+key, value)
}

func (b *prefixedBackend) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	return b.inner.PutIfAbsent(ctx, b.prefix+key, value)
}

func (b *prefixedBackend) Delete(ctx context.Context, key string) error {
	return b.inner.Delete(ctx, b.prefix+key)
}

func (b *prefixedBackend) List(ctx context.Context, prefix string) ([]string, error) {
	keys, err := b.inner.List(ctx, b.prefix+prefix)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if rest, ok := strings.CutPrefix(k, b.prefix); ok {
			out = append(out, rest)
		}
	}
	return out, nil
}

func (b *prefixedBackend) Scan(ctx context.Context, prefix string, fn func(string, []byte) error) error {
	return b.inner.Scan(ctx, b.prefix+prefix, func(k string, v []byte) error {
		rest, ok := strings.CutPrefix(k, b.prefix)
		if !ok {
			return nil
		}
		return fn(rest, v)
	})
}

func (b *prefixedBackend) Exists(ctx context.Context, key string) (bool, error) {
	return b.inner.Exists(ctx, b.prefix+key)
}

// Close is a no-op: the inner backend shares the platform SDK client.
func (b *prefixedBackend) Close() error { return nil }
