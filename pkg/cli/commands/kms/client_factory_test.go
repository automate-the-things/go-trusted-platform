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

package kms

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// statusKMS964 is a KMS client whose UpdateKeyStatus is keyStatusFake.
type statusKMS964 struct {
	quicbaassdk.KMSClient
	fake *keyStatusFake
}

func (c statusKMS964) UpdateKeyStatus(ctx context.Context, req *kms.UpdateKeyStatusRequest) (*kms.UpdateKeyStatusResponse, error) {
	return c.fake.UpdateKeyStatus(ctx, req)
}

func TestFactoryRun964_UsesTheFactoryClient(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	f := flags(cli.OutputFormatJSON)

	fake := &fakeKMSClient{
		revokeKeyFn: func(context.Context, string) error { return nil },
		getKeyMetadataFn: func(_ context.Context, keyID string) (*kms.KeyMetadataResponse, error) {
			return &kms.KeyMetadataResponse{KeyID: keyID, Name: "meta"}, nil
		},
		updateKeyMetadataFn: func(_ context.Context, req *kms.UpdateKeyMetadataRequest) (*kms.KeyMetadataResponse, error) {
			return &kms.KeyMetadataResponse{KeyID: req.KeyID, Name: req.Name}, nil
		},
		getKeyPolicyFn: func(_ context.Context, keyID string) (*kms.KeyPolicy, error) {
			return &kms.KeyPolicy{KeyID: keyID, Version: 1}, nil
		},
		setKeyPolicyFn: func(context.Context, *kms.SetKeyPolicyRequest) error { return nil },
		getSupportedAlgorithmsFn: func(context.Context) (*kms.SupportedAlgorithmsResponse, error) {
			return &kms.SupportedAlgorithmsResponse{Algorithms: []string{"AES-256-GCM"}}, nil
		},
		backendStatusFn: func(context.Context) (*kms.BackendStatusResponse, error) {
			return &kms.BackendStatusResponse{BackendType: "software", Status: "healthy"}, nil
		},
	}
	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) { return fake, nil }))

	cases := []struct {
		name string
		run  func() error
		want string
	}{
		{"algorithms", func() error { return runKeyAlgorithms(f) }, "AES-256-GCM"},
		{"status", func() error { return runKMSStatus(f) }, "healthy"},
		{"revoke", func() error { return runKeyRevoke(f, "k1", "compromised") }, "k1"},
		{"metadata get", func() error { return runKeyMetadataGet(f, "k1") }, "meta"},
		{"metadata update", func() error { return runKeyMetadataUpdate(f, "k1", "renamed", "", nil, nil) }, "renamed"},
		{"policy get", func() error { return runKeyPolicyGet(f, "k1") }, "k1"},
		{"policy set", func() error { return runKeyPolicySet(f, "k1", keyPolicySetOptions{Operations: []string{"sign"}}) }, "k1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := capture964(t, tc.run)
			require.NoError(t, err)
			assert.Contains(t, out, tc.want)
		})
	}

	statusFake := &keyStatusFake{}
	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) {
		return statusKMS964{fake: statusFake}, nil
	}))
	out, err := capture964(t, func() error { return runKeyStatus(f, "k1", 2, kms.KeyStatusDisabled) })
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"key_id": "k1", "version": float64(2), "status": "DISABLED"}, json964(t, out))
}

func TestFactoryRun964_FactoryErrorStopsTheVerb(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	f := flags(cli.OutputFormatJSON)
	t.Cleanup(SetKMSClientFactory(func(*cli.BaseCommand) (quicbaassdk.KMSClient, error) { return nil, errFactory964 }))
	t.Cleanup(SetSecretsClientFactory(func(*cli.BaseCommand) (quicbaassdk.SecretsClient, error) { return nil, errFactory964 }))
	t.Cleanup(setDEKClientFactory(func(*cli.BaseCommand) (dekclient.Client, error) { return nil, errFactory964 }))
	t.Cleanup(setDEKSafetyClientFactory(func(*cli.BaseCommand) (dekSafetyClient, error) { return nil, errFactory964 }))

	ran := false
	runs := map[string]func() error{
		"algorithms":      func() error { return runKeyAlgorithms(f) },
		"status":          func() error { return runKMSStatus(f) },
		"revoke":          func() error { return runKeyRevoke(f, "k1", "compromised") },
		"metadata get":    func() error { return runKeyMetadataGet(f, "k1") },
		"metadata update": func() error { return runKeyMetadataUpdate(f, "k1", "n", "", nil, nil) },
		"policy get":      func() error { return runKeyPolicyGet(f, "k1") },
		"policy set":      func() error { return runKeyPolicySet(f, "k1", keyPolicySetOptions{}) },
		"key status":      func() error { return runKeyStatus(f, "k1", 0, kms.KeyStatusEnabled) },
		"csr":             func() error { return runKeyCSR(f, "k1", "") },
		"secrets": func() error {
			return runSecrets(f, func(context.Context, quicbaassdk.SecretsClient, *cli.Printer, cli.OutputFormat) error {
				ran = true
				return nil
			})
		},
		"dek": func() error {
			return runDEK(f, func(context.Context, dekclient.Client, *cli.Printer) error {
				ran = true
				return nil
			})
		},
		"dek safety": func() error {
			return runDEKSafety(f, func(context.Context, dekSafetyClient, *cli.Printer) error {
				ran = true
				return nil
			})
		},
	}
	for name, run := range runs {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, run(), errFactory964)
		})
	}
	assert.False(t, ran, "no verb runs without its client")
}

func TestFactoryRun964_ActionsGetTheClientAndFormat(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	f := flags(cli.OutputFormatYAML)

	secrets := &fakeSecretsClient964{}
	t.Cleanup(SetSecretsClientFactory(func(*cli.BaseCommand) (quicbaassdk.SecretsClient, error) { return secrets, nil }))
	var gotFormat cli.OutputFormat
	var gotSecrets quicbaassdk.SecretsClient
	require.NoError(t, runSecrets(f, func(_ context.Context, c quicbaassdk.SecretsClient, p *cli.Printer, format cli.OutputFormat) error {
		require.NotNil(t, p)
		gotSecrets, gotFormat = c, format
		return nil
	}))
	assert.Same(t, secrets, gotSecrets)
	assert.Equal(t, cli.OutputFormatYAML, gotFormat)

	actionErr := errors.New("action failed")
	t.Cleanup(setDEKClientFactory(func(*cli.BaseCommand) (dekclient.Client, error) { return nil, nil }))
	require.ErrorIs(t, runDEK(f, func(context.Context, dekclient.Client, *cli.Printer) error { return actionErr }), actionErr)

	t.Cleanup(setDEKSafetyClientFactory(func(*cli.BaseCommand) (dekSafetyClient, error) { return nil, nil }))
	require.ErrorIs(t, runDEKSafety(f, func(context.Context, dekSafetyClient, *cli.Printer) error { return actionErr }), actionErr)
}

// fakeSecretsClient964 is a SecretsClient identity for the factory test; no
// method is called.
type fakeSecretsClient964 struct {
	quicbaassdk.SecretsClient
}

func TestRun964_NoContextFailsBeforeDialing(t *testing.T) {
	f := &cli.CommonFlags{OutputFormat: cli.OutputFormatJSON}
	runs := map[string]func() error{
		"encrypt":         func() error { return runCryptoEncrypt(f, &encryptFlags{}) },
		"decrypt":         func() error { return runCryptoDecrypt(f, &decryptFlags{}) },
		"sign":            func() error { return runCryptoSign(f, &signFlags{}) },
		"verify":          func() error { return runCryptoVerify(f, &verifyFlags{}) },
		"hash":            func() error { return runCryptoHash(f, &hashFlags{}) },
		"hmac":            func() error { return runHMACGenerate(f, &hmacGenerateFlags{}) },
		"hmac verify":     func() error { return runHMACVerify(f, &hmacVerifyFlags{}) },
		"random":          func() error { return runCryptoRandom(f, &randomFlags{numBytes: 1}) },
		"data key":        func() error { return runGenerateDataKey(f, &dataKeyFlags{}) },
		"wrapped key":     func() error { return runGenerateWrappedDataKey(f, &dataKeyFlags{}) },
		"rewrap":          func() error { return runCryptoRewrap(f, &rewrapFlags{}) },
		"batch encrypt":   func() error { return runBatchEncrypt(f, &batchEncryptFlags{}) },
		"batch decrypt":   func() error { return runBatchDecrypt(f, &batchDecryptFlags{}) },
		"key generate":    func() error { return runKeyGenerate(f, "k", "aes-256", "encrypt", false, false, "", "", "") },
		"key get":         func() error { return runKeyGet(f, "k", 0) },
		"key list":        func() error { return runKeyList(f, 1, "") },
		"key delete":      func() error { return runKeyDelete(f, "k", 7, false) },
		"key rotate":      func() error { return runKeyRotate(f, "k", false) },
		"key versions":    func() error { return runKeyVersions(f, "k", 1, "") },
		"key status":      func() error { return runKeyStatus(f, "k", 0, kms.KeyStatusEnabled) },
		"key csr":         func() error { return runKeyCSR(f, "k", "") },
		"algorithms":      func() error { return runKeyAlgorithms(f) },
		"kms status":      func() error { return runKMSStatus(f) },
		"revoke":          func() error { return runKeyRevoke(f, "k", "compromised") },
		"metadata get":    func() error { return runKeyMetadataGet(f, "k") },
		"metadata update": func() error { return runKeyMetadataUpdate(f, "k", "", "", nil, nil) },
		"policy get":      func() error { return runKeyPolicyGet(f, "k") },
		"policy set":      func() error { return runKeyPolicySet(f, "k", keyPolicySetOptions{}) },
		"secrets":         func() error { return runSecrets(f, nil) },
		"dek":             func() error { return runDEK(f, nil) },
		"dek safety":      func() error { return runDEKSafety(f, nil) },
	}
	for name, run := range runs {
		t.Run(name, func(t *testing.T) {
			require.ErrorAs(t, run(), new(cli.ErrNoContextSet))
		})
	}
}
