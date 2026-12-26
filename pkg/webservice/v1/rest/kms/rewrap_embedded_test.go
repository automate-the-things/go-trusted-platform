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
	"bytes"
	"context"
	"testing"
	"time"

	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// TestRewrapOverEmbeddedKMS encrypts, rotates the key, rewraps and decrypts
// through the REST routes on a real embedded key service: the rewrapped
// ciphertext is a new one that still opens to the same plaintext, and only
// under the context it was made with.
func TestRewrapOverEmbeddedKMS(t *testing.T) {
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
	const key = "rewrap-kek"
	plaintext, aad := []byte("a data key"), []byte("volume-1")
	keys := f.SDK().Security().KMS()
	if _, err := keys.GenerateKey(ctx, &kmsclient.GenerateKeyRequest{Name: key, Algorithm: kmsclient.AlgorithmAES256GCM,
		Usage: []kmsclient.KeyUsage{kmsclient.KeyUsageEncrypt, kmsclient.KeyUsageDecrypt}}); err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	client := kmsOverSDK(t, keys, f.SDK().Security().Crypto())

	sealed, err := client.Encrypt(ctx, &platformv1.EncryptRequest{KeyId: key, Plaintext: plaintext, Context: aad})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	rotated, err := client.RotateKey(ctx, &platformv1.RotateKeyRequest{KeyId: key})
	if err != nil {
		t.Fatalf("RotateKey: %v", err)
	}
	if rotated.GetNewVersion() != 2 {
		t.Fatalf("new version = %d, want 2", rotated.GetNewVersion())
	}

	rewrapped, err := client.Rewrap(ctx, &platformv1.RewrapRequest{KeyId: key, Ciphertext: sealed.GetCiphertext(), Context: aad})
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	if rewrapped.GetSourceVersion() != 1 || rewrapped.GetTargetVersion() != 2 {
		t.Errorf("versions = %d to %d, want 1 to 2", rewrapped.GetSourceVersion(), rewrapped.GetTargetVersion())
	}
	if len(rewrapped.GetCiphertext()) == 0 || bytes.Equal(rewrapped.GetCiphertext(), sealed.GetCiphertext()) {
		t.Fatal("the rewrap answered no new ciphertext")
	}

	opened, err := client.Decrypt(ctx, &platformv1.DecryptRequest{KeyId: key, Ciphertext: rewrapped.GetCiphertext(), Context: aad})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(opened.GetPlaintext(), plaintext) {
		t.Fatalf("plaintext = %q, want %q", opened.GetPlaintext(), plaintext)
	}
	if _, err := client.Decrypt(ctx, &platformv1.DecryptRequest{KeyId: key, Ciphertext: rewrapped.GetCiphertext(), Context: []byte("volume-2")}); err == nil {
		t.Fatal("the rewrapped ciphertext opened under another context")
	}
}
