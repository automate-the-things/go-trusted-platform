//go:build raft

// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package kms

import (
	"context"
	"testing"
	"time"

	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestBatchOverEmbeddedKMS encrypts two items through the REST routes on a
// real embedded key service and opens them in one batch, where the item whose
// context is wrong fails alone.
func TestBatchOverEmbeddedKMS(t *testing.T) {
	ctx := context.Background()
	f, err := quicbaas.NewFactory(quicbaas.MemoryTestConfig(t), logging.DefaultLogger(), nil)
	if err != nil {
		t.Fatalf("NewFactory: %v", err)
	}
	if err := f.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		stopCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := f.Stop(stopCtx); err != nil {
			t.Errorf("Stop: %v", err)
		}
	})
	const key = "batch-kek"
	keys := f.SDK().Security().KMS()
	if _, err := keys.GenerateKey(ctx, &kmsclient.GenerateKeyRequest{Name: key, Algorithm: kmsclient.AlgorithmAES256GCM,
		Usage: []kmsclient.KeyUsage{kmsclient.KeyUsageEncrypt, kmsclient.KeyUsageDecrypt}}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	client := kmsOverSDK(t, keys, f.SDK().Security().Crypto())

	sealed, err := client.BatchEncrypt(ctx, &platformv1.BatchEncryptRequest{KeyId: key, Items: []*platformv1.BatchEncryptItem{
		{ItemId: "a", Plaintext: []byte("first"), Context: []byte("volume-1")},
		{ItemId: "b", Plaintext: []byte("second")},
	}})
	if err != nil {
		t.Fatalf("BatchEncrypt: %v", err)
	}
	if sealed.GetSuccessCount() != 2 || len(sealed.GetResults()) != 2 {
		t.Fatalf("encrypt answer = %v, want two successes", sealed)
	}

	open := func(firstContext string) *platformv1.BatchDecryptResponse {
		t.Helper()
		items := make([]*platformv1.BatchDecryptItem, len(sealed.GetResults()))
		for i, result := range sealed.GetResults() {
			items[i] = &platformv1.BatchDecryptItem{ItemId: result.GetItemId(), Ciphertext: result.GetCiphertext(), Nonce: result.GetNonce()}
		}
		items[0].Context = []byte(firstContext)
		opened, err := client.BatchDecrypt(ctx, &platformv1.BatchDecryptRequest{KeyId: key, Items: items})
		if err != nil {
			t.Fatalf("BatchDecrypt: %v", err)
		}
		if len(opened.GetResults()) != 2 {
			t.Fatalf("decrypt answer = %v, want two results", opened)
		}
		return opened
	}

	both := open("volume-1")
	for i, want := range []struct{ id, plaintext string }{{"a", "first"}, {"b", "second"}} {
		if got := both.GetResults()[i]; got.GetItemId() != want.id || string(got.GetPlaintext()) != want.plaintext {
			t.Errorf("result %d = %v, want item %s with %q", i, got, want.id, want.plaintext)
		}
	}

	one := open("volume-2")
	if one.GetSuccessCount() != 1 || one.GetFailureCount() != 1 {
		t.Fatalf("counts = %d and %d, want one success and one failure", one.GetSuccessCount(), one.GetFailureCount())
	}
	if bad := one.GetResults()[0]; bad.GetItemId() != "a" || bad.GetStatus().GetSuccess() || len(bad.GetPlaintext()) != 0 {
		t.Errorf("item under the wrong context = %v, want a failure without a plaintext", bad)
	}
	if good := one.GetResults()[1]; good.GetItemId() != "b" || string(good.GetPlaintext()) != "second" {
		t.Errorf("item beside it = %v, want its plaintext", good)
	}
}
