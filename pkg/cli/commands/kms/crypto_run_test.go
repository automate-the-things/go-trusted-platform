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
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// requireCryptoFailed964 asserts err is the typed failure of operation and
// carries the backend's gRPC status.
func requireCryptoFailed964(t *testing.T, err error, operation string) {
	t.Helper()
	var opErr ErrCryptoOperationFailed
	require.ErrorAs(t, err, &opErr)
	assert.Equal(t, operation, opErr.Operation)
	assert.Equal(t, codes.Unavailable, status.Code(opErr.Err))
}

func TestCryptoRun964_JSONCarriesTheBackendAnswer(t *testing.T) {
	srv := newFakeKMSServer964()
	flags := startKMSServer964(t, srv)
	in := inputFile964(t, "payload")

	cases := []struct {
		name string
		run  func(*cli.CommonFlags) error
		want map[string]any
	}{
		{"encrypt", func(f *cli.CommonFlags) error {
			return runCryptoEncrypt(f, &encryptFlags{keyID: "tenant-kek", inputPath: in, context: "aad", nonce: b64("nonce")})
		}, map[string]any{"key_id": "tenant-kek", "key_version": float64(3), "ciphertext": b64("sealed"), "nonce": b64("nonce-123456")}},
		{"decrypt", func(f *cli.CommonFlags) error {
			return runCryptoDecrypt(f, &decryptFlags{keyID: "tenant-kek", inputPath: in, context: "aad", nonce: b64("nonce"), keyVersion: 3})
		}, map[string]any{"key_id": "tenant-kek", "plaintext": "opened"}},
		{"sign", func(f *cli.CommonFlags) error {
			return runCryptoSign(f, &signFlags{keyID: "signing-key", inputPath: in, hashAlgorithm: "sha256"})
		}, map[string]any{"key_id": "signing-key", "signature": b64("sig-bytes")}},
		{"hash", func(f *cli.CommonFlags) error {
			return runCryptoHash(f, &hashFlags{inputPath: in, algorithm: "sha256", format: "hex"})
		}, map[string]any{"algorithm": "SHA-256", "hash": "deadbeef", "format": "hex", "size_bytes": float64(4)}},
		{"hmac", func(f *cli.CommonFlags) error {
			return runHMACGenerate(f, &hmacGenerateFlags{keyID: "mac-key", inputPath: in, hashAlgorithm: "sha256"})
		}, map[string]any{"key_id": "mac-key", "hmac": b64("mac-bytes")}},
		{"random", func(f *cli.CommonFlags) error {
			return runCryptoRandom(f, &randomFlags{numBytes: 4, format: "hex"})
		}, map[string]any{"random_bytes": "01020304", "num_bytes": float64(4), "format": "hex"}},
		{"data key", func(f *cli.CommonFlags) error {
			return runGenerateDataKey(f, &dataKeyFlags{keyID: "tenant-kek", algorithm: "aes-256", keySize: 32, context: "aad"})
		}, map[string]any{"key_id": "tenant-kek", "plaintext_key": b64("plain-dek"), "encrypted_key": b64("wrapped-dek")}},
		{"wrapped data key", func(f *cli.CommonFlags) error {
			return runGenerateWrappedDataKey(f, &dataKeyFlags{keyID: "tenant-kek", algorithm: "aes-256", keySize: 32, context: "aad"})
		}, map[string]any{"wrapping_key_id": "tenant-kek", "wrapped_key": b64("wrapped-only")}},
		{"rewrap", func(f *cli.CommonFlags) error {
			return runCryptoRewrap(f, &rewrapFlags{keyID: "tenant-kek", inputPath: in, context: "aad", nonce: b64("nonce"), sourceVersion: 2})
		}, map[string]any{"source_version": float64(2), "target_version": float64(3), "ciphertext": b64("resealed"), "nonce": b64("nonce-2")}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := capture964(t, func() error { return tc.run(flags(cli.OutputFormatJSON)) })
			require.NoError(t, err)
			got := json964(t, out)
			for k, v := range tc.want {
				assert.Equal(t, v, got[k], "field %s", k)
			}
		})
	}
}

func TestCryptoRun964_BackendFailureIsTyped(t *testing.T) {
	srv := newFakeKMSServer964()
	srv.fail = errBackend964
	flags := startKMSServer964(t, srv)
	in := inputFile964(t, "payload")
	f := flags(cli.OutputFormatJSON)

	cases := []struct {
		operation string
		run       func() error
	}{
		{"encrypt", func() error { return runCryptoEncrypt(f, &encryptFlags{keyID: "k", inputPath: in}) }},
		{"decrypt", func() error { return runCryptoDecrypt(f, &decryptFlags{keyID: "k", inputPath: in}) }},
		{"sign", func() error { return runCryptoSign(f, &signFlags{keyID: "k", inputPath: in, hashAlgorithm: "sha256"}) }},
		{"verify", func() error {
			return runCryptoVerify(f, &verifyFlags{keyID: "k", inputPath: in, signature: b64("sig"), hashAlgorithm: "sha256"})
		}},
		{"hash", func() error { return runCryptoHash(f, &hashFlags{inputPath: in, algorithm: "sha256"}) }},
		{"generate HMAC", func() error {
			return runHMACGenerate(f, &hmacGenerateFlags{keyID: "k", inputPath: in, hashAlgorithm: "sha256"})
		}},
		{"verify HMAC", func() error {
			return runHMACVerify(f, &hmacVerifyFlags{keyID: "k", inputPath: in, hmac: b64("mac"), hashAlgorithm: "sha256"})
		}},
		{"generate random", func() error { return runCryptoRandom(f, &randomFlags{numBytes: 8}) }},
		{"generate data key", func() error { return runGenerateDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256"}) }},
		{"generate wrapped data key", func() error {
			return runGenerateWrappedDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256"})
		}},
		{"rewrap", func() error { return runCryptoRewrap(f, &rewrapFlags{keyID: "k", inputPath: in}) }},
	}
	for _, tc := range cases {
		t.Run(tc.operation, func(t *testing.T) {
			_, err := capture964(t, tc.run)
			requireCryptoFailed964(t, err, tc.operation)
		})
	}
}

func TestCryptoRun964_RejectsBadInputBeforeTheRPC(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	in := inputFile964(t, "payload")
	notBase64 := inputFile964(t, "%%%not base64%%%")
	missing := filepath.Join(t.TempDir(), "missing")
	f := flags(cli.OutputFormatJSON)

	t.Run("bad base64 fields", func(t *testing.T) {
		cases := []struct {
			field string
			run   func() error
		}{
			{"nonce", func() error { return runCryptoEncrypt(f, &encryptFlags{keyID: "k", inputPath: in, nonce: "%%"}) }},
			{"nonce", func() error { return runCryptoDecrypt(f, &decryptFlags{keyID: "k", inputPath: in, nonce: "%%"}) }},
			{"input", func() error {
				return runCryptoDecrypt(f, &decryptFlags{keyID: "k", inputPath: notBase64, base64In: true})
			}},
			{"nonce", func() error { return runCryptoRewrap(f, &rewrapFlags{keyID: "k", inputPath: in, nonce: "%%"}) }},
			{"input", func() error {
				return runCryptoRewrap(f, &rewrapFlags{keyID: "k", inputPath: notBase64, base64In: true})
			}},
			{"signature", func() error {
				return runCryptoVerify(f, &verifyFlags{keyID: "k", inputPath: in, signature: "%%", hashAlgorithm: "sha256"})
			}},
			{"hmac", func() error {
				return runHMACVerify(f, &hmacVerifyFlags{keyID: "k", inputPath: in, hmac: "%%", hashAlgorithm: "sha256"})
			}},
		}
		for _, tc := range cases {
			err := tc.run()
			var b64Err ErrInvalidBase64
			require.ErrorAs(t, err, &b64Err)
			assert.Equal(t, tc.field, b64Err.Field)
		}
	})

	t.Run("unreadable input file", func(t *testing.T) {
		runs := []func() error{
			func() error { return runCryptoEncrypt(f, &encryptFlags{keyID: "k", inputPath: missing}) },
			func() error { return runCryptoDecrypt(f, &decryptFlags{keyID: "k", inputPath: missing}) },
			func() error { return runCryptoSign(f, &signFlags{keyID: "k", inputPath: missing}) },
			func() error { return runCryptoVerify(f, &verifyFlags{keyID: "k", inputPath: missing}) },
			func() error { return runCryptoHash(f, &hashFlags{inputPath: missing}) },
			func() error { return runHMACGenerate(f, &hmacGenerateFlags{keyID: "k", inputPath: missing}) },
			func() error { return runHMACVerify(f, &hmacVerifyFlags{keyID: "k", inputPath: missing}) },
			func() error { return runCryptoRewrap(f, &rewrapFlags{keyID: "k", inputPath: missing}) },
		}
		for _, run := range runs {
			var inErr ErrInvalidInputFile
			require.ErrorAs(t, run(), &inErr)
			assert.Equal(t, missing, inErr.Path)
		}
	})

	t.Run("bad hash algorithm", func(t *testing.T) {
		runs := []func() error{
			func() error { return runCryptoSign(f, &signFlags{keyID: "k", inputPath: in, hashAlgorithm: "md5"}) },
			func() error {
				return runCryptoVerify(f, &verifyFlags{keyID: "k", inputPath: in, signature: b64("s"), hashAlgorithm: "md5"})
			},
			func() error { return runCryptoHash(f, &hashFlags{inputPath: in, algorithm: "md5"}) },
			func() error {
				return runHMACGenerate(f, &hmacGenerateFlags{keyID: "k", inputPath: in, hashAlgorithm: "md5"})
			},
			func() error {
				return runHMACVerify(f, &hmacVerifyFlags{keyID: "k", inputPath: in, hmac: b64("m"), hashAlgorithm: "md5"})
			},
		}
		for _, run := range runs {
			var algErr ErrInvalidHashAlgorithm
			require.ErrorAs(t, run(), &algErr)
		}
	})

	t.Run("bad data key algorithm", func(t *testing.T) {
		for _, run := range []func(*cli.CommonFlags, *dataKeyFlags) error{runGenerateDataKey, runGenerateWrappedDataKey} {
			var algErr ErrInvalidAlgorithm
			require.ErrorAs(t, run(f, &dataKeyFlags{keyID: "k", algorithm: "rot13"}), &algErr)
			assert.Equal(t, "rot13", algErr.Algorithm)
		}
	})

	t.Run("no signature or hmac", func(t *testing.T) {
		require.ErrorAs(t, runCryptoVerify(f, &verifyFlags{keyID: "k", inputPath: in, hashAlgorithm: "sha256"}), new(ErrSignatureRequired))
		require.ErrorAs(t, runHMACVerify(f, &hmacVerifyFlags{keyID: "k", inputPath: in, hashAlgorithm: "sha256"}), new(ErrHMACRequired))
	})

	t.Run("signature and hmac read from files", func(t *testing.T) {
		sigPath := inputFile964(t, "sig")
		_, err := capture964(t, func() error {
			return runCryptoVerify(f, &verifyFlags{keyID: "k", inputPath: in, signaturePath: sigPath, hashAlgorithm: "sha256"})
		})
		require.NoError(t, err)
		_, err = capture964(t, func() error {
			return runHMACVerify(f, &hmacVerifyFlags{keyID: "k", inputPath: in, hmacPath: sigPath, hashAlgorithm: "sha256"})
		})
		require.NoError(t, err)
	})

	t.Run("non-positive random byte count", func(t *testing.T) {
		var countErr ErrInvalidByteCount
		require.ErrorAs(t, runCryptoRandom(f, &randomFlags{numBytes: 0}), &countErr)
		assert.Equal(t, int32(0), countErr.Count)
	})
}

func TestCryptoRun964_VerifyReportsAnInvalidVerdict(t *testing.T) {
	srv := newFakeKMSServer964()
	srv.verify = &platformv1.VerifyResponse{KeyId: "signing-key", KeyVersion: 1, Valid: false}
	srv.verifyHMAC = &platformv1.VerifyHMACResponse{KeyId: "mac-key", KeyVersion: 2, Valid: false}
	flags := startKMSServer964(t, srv)
	in := inputFile964(t, "payload")
	f := flags(cli.OutputFormatJSON)

	out, err := capture964(t, func() error {
		return runCryptoVerify(f, &verifyFlags{keyID: "signing-key", inputPath: in, signature: b64("sig"), hashAlgorithm: "sha256", keyVersion: 1})
	})
	var failed ErrVerificationFailed
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, ErrVerificationFailed{Operation: "Signature", KeyID: "signing-key", KeyVersion: 1}, failed)
	assert.Equal(t, false, json964(t, out)["valid"])

	_, err = capture964(t, func() error {
		return runHMACVerify(f, &hmacVerifyFlags{keyID: "mac-key", inputPath: in, hmac: b64("mac"), hashAlgorithm: "sha256", keyVersion: 2})
	})
	require.ErrorAs(t, err, &failed)
	assert.Equal(t, ErrVerificationFailed{Operation: "HMAC", KeyID: "mac-key", KeyVersion: 2}, failed)
}

func TestCryptoRun964_TableWritesTheOutputFile(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	in := inputFile964(t, "payload")
	f := flags(cli.OutputFormatTable)
	dir := t.TempDir()

	cases := []struct {
		name   string
		run    func(out string) error
		want   string
		banner string
	}{
		{"encrypt base64", func(out string) error {
			return runCryptoEncrypt(f, &encryptFlags{keyID: "k", inputPath: in, outputPath: out, base64Out: true})
		}, b64("sealed"), "Data encrypted successfully"},
		{"decrypt", func(out string) error {
			return runCryptoDecrypt(f, &decryptFlags{keyID: "k", inputPath: in, outputPath: out})
		}, "opened", "Data decrypted successfully"},
		{"sign", func(out string) error {
			return runCryptoSign(f, &signFlags{keyID: "k", inputPath: in, outputPath: out, hashAlgorithm: "sha256"})
		}, "sig-bytes", "Message signed successfully"},
		{"hash base64", func(out string) error {
			return runCryptoHash(f, &hashFlags{inputPath: in, outputPath: out, algorithm: "sha256", format: "base64"})
		}, base64.StdEncoding.EncodeToString([]byte{0xde, 0xad, 0xbe, 0xef}), "Hash computed"},
		{"hmac", func(out string) error {
			return runHMACGenerate(f, &hmacGenerateFlags{keyID: "k", inputPath: in, outputPath: out, hashAlgorithm: "sha256"})
		}, "mac-bytes", "HMAC"},
		{"random raw", func(out string) error {
			return runCryptoRandom(f, &randomFlags{numBytes: 4, outputPath: out, format: "raw"})
		}, "\x01\x02\x03\x04", "random"},
		{"data key", func(out string) error {
			return runGenerateDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256", outputPath: out})
		}, b64("wrapped-dek"), "Encrypted Key File"},
		{"wrapped data key", func(out string) error {
			return runGenerateWrappedDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256", outputPath: out})
		}, b64("wrapped-only"), "Wrapped data encryption key generated"},
		{"rewrap", func(out string) error {
			return runCryptoRewrap(f, &rewrapFlags{keyID: "k", inputPath: in, outputPath: out})
		}, "resealed", "rewrapped"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			outPath := filepath.Join(dir, tc.name)
			stdout, err := capture964(t, func() error { return tc.run(outPath) })
			require.NoError(t, err)
			written, err := os.ReadFile(outPath)
			require.NoError(t, err)
			assert.Equal(t, tc.want, string(written))
			assert.Contains(t, stdout, tc.banner)
		})
	}
}

func TestCryptoRun964_TableWritesToStdout(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	in := inputFile964(t, "payload")
	f := flags(cli.OutputFormatTable)

	cases := []struct {
		name string
		run  func() error
		want string
	}{
		{"encrypt raw", func() error { return runCryptoEncrypt(f, &encryptFlags{keyID: "k", inputPath: in}) }, "sealed"},
		{"decrypt raw", func() error { return runCryptoDecrypt(f, &decryptFlags{keyID: "k", inputPath: in}) }, "opened"},
		{"hash hex", func() error { return runCryptoHash(f, &hashFlags{inputPath: in, algorithm: "sha256", format: "hex"}) }, "deadbeef\n"},
		{"random hex", func() error { return runCryptoRandom(f, &randomFlags{numBytes: 4, format: "hex"}) }, "01020304\n"},
		{"random base64", func() error { return runCryptoRandom(f, &randomFlags{numBytes: 4, format: "base64"}) }, base64.StdEncoding.EncodeToString([]byte{1, 2, 3, 4})},
		{"wrapped data key", func() error {
			return runGenerateWrappedDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256"})
		}, b64("wrapped-only")},
		{"data key", func() error {
			return runGenerateDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256"})
		}, "Data encryption key generated"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := capture964(t, tc.run)
			require.NoError(t, err)
			assert.Contains(t, out, tc.want)
		})
	}
}

func TestCryptoRun964_DecryptSendsTheDecodedCiphertext(t *testing.T) {
	srv := newFakeKMSServer964()
	flags := startKMSServer964(t, srv)
	in := inputFile964(t, b64("ciphertext"))

	_, err := capture964(t, func() error {
		return runCryptoDecrypt(flags(cli.OutputFormatJSON), &decryptFlags{keyID: "tenant-kek", inputPath: in, base64In: true, keyVersion: 3})
	})
	require.NoError(t, err)
	got := srv.gotDecrypt.Load()
	require.NotNil(t, got)
	assert.Equal(t, []byte("ciphertext"), got.GetCiphertext())
	assert.Equal(t, uint64(3), got.GetKeyVersion())
}

func TestCryptoRun964_RejectsAnUnknownOutputFormat(t *testing.T) {
	flags := startKMSServer964(t, newFakeKMSServer964())
	in := inputFile964(t, "payload")
	batchIn := inputFile964(t, `[{"plaintext":"a","ciphertext":"`+b64("c")+`"}]`)
	f := flags(cli.OutputFormat("xml"))

	runs := map[string]func() error{
		"encrypt": func() error { return runCryptoEncrypt(f, &encryptFlags{keyID: "k", inputPath: in}) },
		"decrypt": func() error { return runCryptoDecrypt(f, &decryptFlags{keyID: "k", inputPath: in}) },
		"sign":    func() error { return runCryptoSign(f, &signFlags{keyID: "k", inputPath: in, hashAlgorithm: "sha256"}) },
		"verify": func() error {
			return runCryptoVerify(f, &verifyFlags{keyID: "k", inputPath: in, signature: b64("s"), hashAlgorithm: "sha256"})
		},
		"hash": func() error { return runCryptoHash(f, &hashFlags{inputPath: in, algorithm: "sha256"}) },
		"hmac": func() error {
			return runHMACGenerate(f, &hmacGenerateFlags{keyID: "k", inputPath: in, hashAlgorithm: "sha256"})
		},
		"random":      func() error { return runCryptoRandom(f, &randomFlags{numBytes: 4}) },
		"data key":    func() error { return runGenerateDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256"}) },
		"wrapped key": func() error { return runGenerateWrappedDataKey(f, &dataKeyFlags{keyID: "k", algorithm: "aes-256"}) },
		"rewrap":      func() error { return runCryptoRewrap(f, &rewrapFlags{keyID: "k", inputPath: in}) },
		"batch encrypt": func() error {
			return runBatchEncrypt(f, &batchEncryptFlags{keyID: "k", inputPath: batchIn})
		},
		"batch decrypt": func() error {
			return runBatchDecrypt(f, &batchDecryptFlags{keyID: "k", inputPath: batchIn})
		},
		"key get":    func() error { return runKeyGet(f, "k", 0) },
		"key list":   func() error { return runKeyList(f, 10, "") },
		"key delete": func() error { return runKeyDelete(f, "k", 7, false) },
		"key rotate": func() error { return runKeyRotate(f, "k", true) },
		"key generate": func() error {
			return runKeyGenerate(f, "k", "aes-256", "encrypt", false, false, "", "", "")
		},
	}
	for name, run := range runs {
		t.Run(name, func(t *testing.T) {
			var formatErr cli.ErrInvalidOutputFormat
			require.ErrorAs(t, run(), &formatErr)
			assert.Equal(t, "xml", formatErr.Format)
		})
	}
}
