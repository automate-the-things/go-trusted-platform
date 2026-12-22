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
	"strings"

	xkmsstorage "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/storage"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// errCARevocationStoreUnavailable refuses the CA when platformd has no
// QuicBaaS SDK client to keep its revocations in. go-xkms requires a durable,
// replicated revocation store and has no in-memory fallback, so neither has
// platformd.
type errCARevocationStoreUnavailable struct{}

func (errCARevocationStoreUnavailable) Error() string {
	return "ca: revocation store unavailable: QuicBaaS SDK client not initialized"
}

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
	backend, err := quicbaas.NewPinStoreBackend(dbFactory.SDKClient())
	if err != nil {
		return nil, err
	}
	cn := ""
	if len(app.CAConfig.Identity) > 0 {
		cn = app.CAConfig.Identity[0].Subject.CommonName
	}
	return &prefixedBackend{inner: backend, prefix: "/ca/" + cn + "/revocations/"}, nil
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
