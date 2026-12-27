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

package registry

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func TestDefaultRegistryConfig(t *testing.T) {
	cfg := DefaultRegistryConfig()

	if cfg.ListenAddr == "" {
		t.Error("expected non-empty listen address")
	}

	if cfg.ReadTimeout <= 0 {
		t.Error("expected positive read timeout")
	}

	if cfg.WriteTimeout <= 0 {
		t.Error("expected positive write timeout")
	}

	if cfg.MaxConcurrentPulls <= 0 {
		t.Error("expected positive max concurrent pulls")
	}

	if cfg.MaxConcurrentPushes <= 0 {
		t.Error("expected positive max concurrent pushes")
	}

	// Default config has TLS enabled but no certs, so validation fails
	// This is expected - production deployment must provide certs
	// For testing, we verify the structure is correct
	if !cfg.TLS.Enabled {
		t.Error("TLS should be enabled by default")
	}
}

func TestDefaultTLSConfig(t *testing.T) {
	cfg := DefaultTLSConfig()

	if !cfg.Enabled {
		t.Error("TLS should be enabled by default")
	}

	if cfg.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Error("expected client cert verification by default")
	}

	// The registry speaks TLS 1.3 only: it carries no version setting and
	// no TLS 1.2 cipher list, since TLS 1.3 has its own suites.
	if len(cfg.CipherSuites) != 0 {
		t.Errorf("expected no default cipher suites, got %v", cfg.CipherSuites)
	}
}

func TestDefaultAttestationConfig(t *testing.T) {
	cfg := DefaultAttestationConfig()

	if !cfg.RequireAttestation {
		t.Error("attestation should be required by default")
	}

	if cfg.RequiredPCRs == nil {
		t.Error("RequiredPCRs should not be nil")
	}

	if cfg.NonceValidityDuration <= 0 {
		t.Error("expected positive nonce validity duration")
	}

	if cfg.QuoteMaxAge <= 0 {
		t.Error("expected positive quote max age")
	}

	if cfg.CacheSessionDuration <= 0 {
		t.Error("expected positive cache session duration")
	}
}

func TestDefaultStorageConfig(t *testing.T) {
	cfg := DefaultStorageConfig()

	if cfg.Addr == "" {
		t.Error("expected non-empty QuicBaaS address")
	}

	if cfg.Namespace == "" {
		t.Error("expected non-empty namespace")
	}

	if !cfg.Encrypted {
		t.Error("encryption should be enabled by default")
	}

	if cfg.ConnectionTimeout <= 0 {
		t.Error("expected positive connection timeout")
	}

	if cfg.RequestTimeout <= 0 {
		t.Error("expected positive request timeout")
	}
}

func TestDefaultEncryptionConfig(t *testing.T) {
	cfg := DefaultEncryptionConfig()

	if cfg.QuicBaaSAddr == "" {
		t.Error("expected non-empty QuicBaaS address")
	}

	if cfg.KeyNamespace == "" {
		t.Error("expected non-empty key namespace")
	}

	if cfg.Algorithm == "" {
		t.Error("expected non-empty algorithm")
	}

	if cfg.Algorithm != "AES-256-GCM" {
		t.Errorf("expected AES-256-GCM algorithm, got: %s", cfg.Algorithm)
	}

	if !cfg.EncryptByDefault {
		t.Error("encrypt by default should be true")
	}

	if cfg.DEKCacheSize <= 0 {
		t.Error("expected positive DEK cache size")
	}

	if cfg.DEKCacheTTL <= 0 {
		t.Error("expected positive DEK cache TTL")
	}
}

// validTestConfigForConfigTests returns a complete valid config for validation tests
func validTestConfigForConfigTests() RegistryConfig {
	cfg := DefaultRegistryConfig()
	// Provide TLS certs for validation
	cfg.TLS.CertFile = "/path/to/cert.pem"
	cfg.TLS.KeyFile = "/path/to/key.pem"
	// Provide storage key for validation
	cfg.Storage.KeyID = "test-key"
	return cfg
}

func TestRegistryConfigValidate(t *testing.T) {
	tests := []struct {
		name        string
		modify      func(*RegistryConfig)
		expectError bool
		errorField  string
	}{
		{
			name:        "valid complete config",
			modify:      func(c *RegistryConfig) {},
			expectError: false,
		},
		{
			name: "empty listen address",
			modify: func(c *RegistryConfig) {
				c.ListenAddr = ""
			},
			expectError: true,
			errorField:  "listen_addr",
		},
		{
			name: "zero read timeout",
			modify: func(c *RegistryConfig) {
				c.ReadTimeout = 0
			},
			expectError: true,
			errorField:  "read_timeout",
		},
		{
			name: "zero write timeout",
			modify: func(c *RegistryConfig) {
				c.WriteTimeout = 0
			},
			expectError: true,
			errorField:  "write_timeout",
		},
		{
			name: "zero max concurrent pulls",
			modify: func(c *RegistryConfig) {
				c.MaxConcurrentPulls = 0
			},
			expectError: true,
			errorField:  "max_concurrent_pulls",
		},
		{
			name: "zero max concurrent pushes",
			modify: func(c *RegistryConfig) {
				c.MaxConcurrentPushes = 0
			},
			expectError: true,
			errorField:  "max_concurrent_pushes",
		},
		{
			name: "tls disabled is valid without certs",
			modify: func(c *RegistryConfig) {
				c.TLS.Enabled = false
				c.TLS.CertFile = ""
				c.TLS.KeyFile = ""
			},
			expectError: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validTestConfigForConfigTests()
			tt.modify(&cfg)

			err := cfg.Validate()
			if tt.expectError {
				if err == nil {
					t.Error("expected error but got nil")
					return
				}
				var invalidCfg ErrInvalidConfig
				if !errors.As(err, &invalidCfg) {
					t.Errorf("expected ErrInvalidConfig, got: %T", err)
				}
			} else if err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestTLSConfigValidate(t *testing.T) {
	tests := []struct {
		name        string
		cfg         TLSConfig
		expectError bool
	}{
		{
			name: "disabled TLS is valid",
			cfg: TLSConfig{
				Enabled: false,
			},
			expectError: false,
		},
		{
			name: "valid enabled TLS",
			cfg: TLSConfig{
				Enabled:  true,
				CertFile: "/path/to/cert.pem",
				KeyFile:  "/path/to/key.pem",
			},
			expectError: false,
		},
		{
			name: "enabled TLS missing cert file",
			cfg: TLSConfig{
				Enabled: true,
				KeyFile: "/path/to/key.pem",
			},
			expectError: true,
		},
		{
			name: "enabled TLS missing key file",
			cfg: TLSConfig{
				Enabled:  true,
				CertFile: "/path/to/cert.pem",
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.expectError && err == nil {
				t.Error("expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestAttestationConfigValidate(t *testing.T) {
	tests := []struct {
		name        string
		cfg         RegistryAttestationConfig
		expectError bool
	}{
		{
			name: "disabled attestation is valid",
			cfg: RegistryAttestationConfig{
				RequireAttestation: false,
			},
			expectError: false,
		},
		{
			name: "valid enabled attestation",
			cfg: RegistryAttestationConfig{
				RequireAttestation:    true,
				NonceValidityDuration: 5 * time.Minute,
				QuoteMaxAge:           10 * time.Minute,
				CacheSessionDuration:  1 * time.Hour,
			},
			expectError: false,
		},
		{
			name: "zero nonce validity",
			cfg: RegistryAttestationConfig{
				RequireAttestation:    true,
				NonceValidityDuration: 0,
				QuoteMaxAge:           10 * time.Minute,
				CacheSessionDuration:  1 * time.Hour,
			},
			expectError: true,
		},
		{
			name: "zero quote max age",
			cfg: RegistryAttestationConfig{
				RequireAttestation:    true,
				NonceValidityDuration: 5 * time.Minute,
				QuoteMaxAge:           0,
				CacheSessionDuration:  1 * time.Hour,
			},
			expectError: true,
		},
		{
			name: "allowed AIK fingerprint",
			cfg: RegistryAttestationConfig{
				RequireAttestation:    true,
				NonceValidityDuration: 5 * time.Minute,
				QuoteMaxAge:           10 * time.Minute,
				CacheSessionDuration:  1 * time.Hour,
				AllowedAIKs:           []string{strings.Repeat("ab", 32)},
			},
			expectError: false,
		},
		{
			name: "legacy 32-character allowed AIK entry",
			cfg: RegistryAttestationConfig{
				RequireAttestation:    true,
				NonceValidityDuration: 5 * time.Minute,
				QuoteMaxAge:           10 * time.Minute,
				CacheSessionDuration:  1 * time.Hour,
				AllowedAIKs:           []string{strings.Repeat("ab", 16)},
			},
			expectError: true,
		},
		{
			name: "legacy allowed AIK entry with attestation disabled",
			cfg: RegistryAttestationConfig{
				AllowedAIKs: []string{strings.Repeat("ab", 16)},
			},
			expectError: true,
		},
		{
			name: "zero cache session duration",
			cfg: RegistryAttestationConfig{
				RequireAttestation:    true,
				NonceValidityDuration: 5 * time.Minute,
				QuoteMaxAge:           10 * time.Minute,
				CacheSessionDuration:  0,
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.expectError && err == nil {
				t.Error("expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

// TestAttestationConfigValidateDoesNotEchoAllowedAIK: a refused
// allowed_aiks entry is named by its index and length, never its text, so
// a key or secret pasted into the field stays out of the logs.
func TestAttestationConfigValidateDoesNotEchoAllowedAIK(t *testing.T) {
	pasted := "pasted-secret-value-" + strings.Repeat("Q", 44)
	cfg := RegistryAttestationConfig{AllowedAIKs: []string{strings.Repeat("ab", 32), pasted}}
	err := cfg.Validate()
	var invalid ErrInvalidConfig
	if !errors.As(err, &invalid) || invalid.Field != "attestation.allowed_aiks" {
		t.Fatalf("Validate = %v, want ErrInvalidConfig for attestation.allowed_aiks", err)
	}
	if strings.Contains(err.Error(), "pasted-secret-value") {
		t.Fatalf("error %v echoes the refused entry", err)
	}
	if !strings.Contains(invalid.Reason, "entry 1") || !strings.Contains(invalid.Reason, "re-enroll") {
		t.Fatalf("error %v does not name the entry's index and the re-enrollment", err)
	}
}

func TestStorageConfigValidate(t *testing.T) {
	tests := []struct {
		name        string
		cfg         StorageConfig
		expectError bool
	}{
		{
			name: "valid storage config",
			cfg: StorageConfig{
				Addr:              "localhost:9000",
				Namespace:         "registry",
				Encrypted:         true,
				KeyID:             "my-key",
				ConnectionTimeout: 10 * time.Second,
				RequestTimeout:    30 * time.Second,
				MaxRetries:        3,
			},
			expectError: false,
		},
		{
			name: "empty address",
			cfg: StorageConfig{
				Addr:              "",
				Namespace:         "registry",
				ConnectionTimeout: 10 * time.Second,
				RequestTimeout:    30 * time.Second,
			},
			expectError: true,
		},
		{
			name: "empty namespace",
			cfg: StorageConfig{
				Addr:              "localhost:9000",
				Namespace:         "",
				ConnectionTimeout: 10 * time.Second,
				RequestTimeout:    30 * time.Second,
			},
			expectError: true,
		},
		{
			name: "encrypted without key ID",
			cfg: StorageConfig{
				Addr:              "localhost:9000",
				Namespace:         "registry",
				Encrypted:         true,
				KeyID:             "",
				ConnectionTimeout: 10 * time.Second,
				RequestTimeout:    30 * time.Second,
			},
			expectError: true,
		},
		{
			name: "zero connection timeout",
			cfg: StorageConfig{
				Addr:              "localhost:9000",
				Namespace:         "registry",
				ConnectionTimeout: 0,
				RequestTimeout:    30 * time.Second,
			},
			expectError: true,
		},
		{
			name: "zero request timeout",
			cfg: StorageConfig{
				Addr:              "localhost:9000",
				Namespace:         "registry",
				ConnectionTimeout: 10 * time.Second,
				RequestTimeout:    0,
			},
			expectError: true,
		},
		{
			name: "negative max retries",
			cfg: StorageConfig{
				Addr:              "localhost:9000",
				Namespace:         "registry",
				ConnectionTimeout: 10 * time.Second,
				RequestTimeout:    30 * time.Second,
				MaxRetries:        -1,
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.expectError && err == nil {
				t.Error("expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestEncryptionConfigValidate(t *testing.T) {
	tests := []struct {
		name        string
		cfg         EncryptionConfig
		expectError bool
	}{
		{
			name: "valid encryption config",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "localhost:9000",
				KeyNamespace: "registry-keys",
				Algorithm:    "AES-256-GCM",
				DEKCacheSize: 100,
				DEKCacheTTL:  1 * time.Hour,
			},
			expectError: false,
		},
		{
			name: "AES-128-GCM is valid",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "localhost:9000",
				KeyNamespace: "registry-keys",
				Algorithm:    "AES-128-GCM",
				DEKCacheSize: 100,
				DEKCacheTTL:  1 * time.Hour,
			},
			expectError: false,
		},
		{
			name: "empty QuicBaaS address",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "",
				KeyNamespace: "registry-keys",
				Algorithm:    "AES-256-GCM",
				DEKCacheSize: 100,
				DEKCacheTTL:  1 * time.Hour,
			},
			expectError: true,
		},
		{
			name: "empty key namespace",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "localhost:9000",
				KeyNamespace: "",
				Algorithm:    "AES-256-GCM",
				DEKCacheSize: 100,
				DEKCacheTTL:  1 * time.Hour,
			},
			expectError: true,
		},
		{
			name: "empty algorithm",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "localhost:9000",
				KeyNamespace: "registry-keys",
				Algorithm:    "",
				DEKCacheSize: 100,
				DEKCacheTTL:  1 * time.Hour,
			},
			expectError: true,
		},
		{
			name: "unsupported algorithm",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "localhost:9000",
				KeyNamespace: "registry-keys",
				Algorithm:    "ChaCha20-Poly1305",
				DEKCacheSize: 100,
				DEKCacheTTL:  1 * time.Hour,
			},
			expectError: true,
		},
		{
			name: "zero DEK cache size",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "localhost:9000",
				KeyNamespace: "registry-keys",
				Algorithm:    "AES-256-GCM",
				DEKCacheSize: 0,
				DEKCacheTTL:  1 * time.Hour,
			},
			expectError: true,
		},
		{
			name: "zero DEK cache TTL",
			cfg: EncryptionConfig{
				QuicBaaSAddr: "localhost:9000",
				KeyNamespace: "registry-keys",
				Algorithm:    "AES-256-GCM",
				DEKCacheSize: 100,
				DEKCacheTTL:  0,
			},
			expectError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.cfg.Validate()
			if tt.expectError && err == nil {
				t.Error("expected error but got nil")
			}
			if !tt.expectError && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestRegistryConfigValidateWithTLSError(t *testing.T) {
	cfg := validTestConfigForConfigTests()
	cfg.TLS.Enabled = true
	cfg.TLS.CertFile = "" // Invalid - missing cert file

	err := cfg.Validate()
	if err == nil {
		t.Error("expected TLS validation error")
	}
}

func TestRegistryConfigValidateWithAttestationError(t *testing.T) {
	cfg := validTestConfigForConfigTests()
	cfg.Attestation.RequireAttestation = true
	cfg.Attestation.NonceValidityDuration = 0 // Invalid

	err := cfg.Validate()
	if err == nil {
		t.Error("expected attestation validation error")
	}
}

func TestRegistryConfigValidateWithStorageError(t *testing.T) {
	cfg := validTestConfigForConfigTests()
	cfg.Storage.Addr = "" // Invalid

	err := cfg.Validate()
	if err == nil {
		t.Error("expected storage validation error")
	}
}

func TestRegistryConfigValidateWithEncryptionError(t *testing.T) {
	cfg := validTestConfigForConfigTests()
	cfg.Encryption.Algorithm = "INVALID" // Invalid

	err := cfg.Validate()
	if err == nil {
		t.Error("expected encryption validation error")
	}
}

func TestStorageConfigNonEncrypted(t *testing.T) {
	cfg := StorageConfig{
		Addr:              "localhost:9000",
		Namespace:         "registry",
		Encrypted:         false, // Not encrypted, so KeyID can be empty
		KeyID:             "",
		ConnectionTimeout: 10 * time.Second,
		RequestTimeout:    30 * time.Second,
		MaxRetries:        0, // Zero retries is valid
	}

	err := cfg.Validate()
	if err != nil {
		t.Errorf("non-encrypted config should be valid: %v", err)
	}
}

// An old configuration that still names min_version is refused with the key
// named: the registry speaks TLS 1.3 only and has no version setting.
func TestTLSConfig_RemovedMinVersionKeyIsRefused(t *testing.T) {
	for name, d := range map[string]tlsDecoder{
		"yaml": {
			doc:    "tls:\n  enabled: true\n  cert_file: /path/to/cert.pem\n  min_version: 771\n",
			decode: func(b []byte, c *RegistryConfig) error { return yaml.Unmarshal(b, c) },
		},
		"json": {
			doc:    `{"tls":{"enabled":true,"cert_file":"/path/to/cert.pem","min_version":771}}`,
			decode: func(b []byte, c *RegistryConfig) error { return json.Unmarshal(b, c) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultRegistryConfig()
			err := d.decode([]byte(d.doc), &cfg)
			var invalid ErrInvalidConfig
			if !errors.As(err, &invalid) {
				t.Fatalf("expected ErrInvalidConfig, got %v", err)
			}
			if invalid.Field != "tls.min_version" {
				t.Errorf("Field = %q, want tls.min_version", invalid.Field)
			}
			if !strings.Contains(err.Error(), "min_version") {
				t.Errorf("error %q does not name the key", err)
			}
		})
	}
}

// The removed key is refused however the decoder comes to it: through a YAML
// merge, in another letter case that encoding/json accepts, or with no value.
func TestTLSConfig_RemovedMinVersionKeyIsRefusedInEveryForm(t *testing.T) {
	looseYAML := func(b []byte, c *RegistryConfig) error { return yaml.Unmarshal(b, c) }
	looseJSON := func(b []byte, c *RegistryConfig) error { return json.Unmarshal(b, c) }
	const merged = "tls:\n  <<: {cert_file: /c.pem, min_version: 771}\n  enabled: true\n"
	const listMerged = "tls:\n  <<: [{cert_file: /c.pem}, {min_version: 771}]\n"
	for name, d := range map[string]tlsDecoder{
		"yaml merge":              {merged, looseYAML},
		"yaml merge, strict":      {merged, strictYAML},
		"yaml merge of a list":    {listMerged, looseYAML},
		"yaml null":               {"tls:\n  min_version:\n", looseYAML},
		"yaml wrong type":         {"tls:\n  min_version: [1]\n", looseYAML},
		"json upper case":         {`{"tls":{"MIN_VERSION":771}}`, looseJSON},
		"json upper case, strict": {`{"tls":{"MIN_VERSION":771}}`, strictJSON},
		"json mixed case":         {`{"TLS":{"Min_Version":771}}`, looseJSON},
		"json null":               {`{"tls":{"min_version":null}}`, looseJSON},
		"json wrong type":         {`{"tls":{"min_version":"1.2"}}`, looseJSON},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultRegistryConfig()
			err := d.decode([]byte(d.doc), &cfg)
			var invalid ErrInvalidConfig
			if !errors.As(err, &invalid) || invalid.Field != "tls.min_version" {
				t.Fatalf("got %v, want ErrInvalidConfig on tls.min_version", err)
			}
		})
	}
}

// A YAML merge or anchor without the removed key decodes as before.
func TestTLSConfig_DecodesAYAMLMerge(t *testing.T) {
	cfg := DefaultRegistryConfig()
	doc := "tls:\n  <<: {cert_file: /merged.pem, key_file: /k.pem}\n  cert_file: /own.pem\n"
	if err := strictYAML([]byte(doc), &cfg); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cfg.TLS.CertFile != "/own.pem" || cfg.TLS.KeyFile != "/k.pem" || !cfg.TLS.Enabled {
		t.Errorf("merge not decoded: %+v", cfg.TLS)
	}
}

// strictYAML and strictJSON decode the way a loader that refuses unknown keys
// does.
func strictYAML(b []byte, c *RegistryConfig) error {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	return dec.Decode(c)
}

func strictJSON(b []byte, c *RegistryConfig) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(c)
}

// A strict decoder stays strict inside the tls section: a key it never had is
// refused, and its own keys still decode over the defaults.
func TestTLSConfig_StrictDecodersStayStrict(t *testing.T) {
	for name, d := range map[string]struct {
		decode         func([]byte, *RegistryConfig) error
		unknown, known string
	}{
		"yaml": {strictYAML, "tls:\n  cert_flie: /c.pem\n", "tls:\n  cert_file: /c.pem\n"},
		"json": {strictJSON, `{"tls":{"cert_flie":"/c.pem"}}`, `{"tls":{"cert_file":"/c.pem"}}`},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultRegistryConfig()
			err := d.decode([]byte(d.unknown), &cfg)
			if err == nil || !strings.Contains(err.Error(), "cert_flie") {
				t.Fatalf("unknown key: got %v, want an error that names cert_flie", err)
			}

			cfg = DefaultRegistryConfig()
			if err := d.decode([]byte(d.known), &cfg); err != nil {
				t.Fatalf("known key: %v", err)
			}
			if cfg.TLS.CertFile != "/c.pem" || !cfg.TLS.Enabled {
				t.Errorf("not decoded over the defaults: %+v", cfg.TLS)
			}
		})
	}
}

// An encoded configuration does not carry the removed key, so it reads back.
func TestTLSConfig_EncodesWithoutTheRemovedKey(t *testing.T) {
	want := DefaultRegistryConfig()
	for name, codec := range map[string]struct {
		encode func(any) ([]byte, error)
		decode func([]byte, *RegistryConfig) error
	}{
		"yaml": {yaml.Marshal, strictYAML},
		"json": {json.Marshal, strictJSON},
	} {
		t.Run(name, func(t *testing.T) {
			doc, err := codec.encode(want)
			if err != nil {
				t.Fatalf("encode: %v", err)
			}
			if strings.Contains(string(doc), "min_version") {
				t.Errorf("the removed key is encoded: %s", doc)
			}
			var got RegistryConfig
			if err := codec.decode(doc, &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got.TLS.ClientAuth != want.TLS.ClientAuth || got.TLS.Enabled != want.TLS.Enabled {
				t.Errorf("read back %+v, want %+v", got.TLS, want.TLS)
			}
		})
	}
}

// The removed setting is not reachable from Go either: TLSConfig has no
// MinVersion, its own or promoted, that a caller could set.
func TestTLSConfig_HasNoMinVersionField(t *testing.T) {
	if f, ok := reflect.TypeFor[TLSConfig]().FieldByName("MinVersion"); ok {
		t.Errorf("TLSConfig has the field %s %s", f.Name, f.Type)
	}
}

// tlsDecoder is one encoding of a registry configuration document.
type tlsDecoder struct {
	doc    string
	decode func([]byte, *RegistryConfig) error
}

// A tls section without the removed key decodes as before, over the defaults.
func TestTLSConfig_DecodesItsKeys(t *testing.T) {
	for name, d := range map[string]tlsDecoder{
		"yaml": {
			doc:    "tls:\n  cert_file: /path/to/cert.pem\n  key_file: /path/to/key.pem\n",
			decode: func(b []byte, c *RegistryConfig) error { return yaml.Unmarshal(b, c) },
		},
		"json": {
			doc:    `{"tls":{"cert_file":"/path/to/cert.pem","key_file":"/path/to/key.pem"}}`,
			decode: func(b []byte, c *RegistryConfig) error { return json.Unmarshal(b, c) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := DefaultRegistryConfig()
			if err := d.decode([]byte(d.doc), &cfg); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if cfg.TLS.CertFile != "/path/to/cert.pem" || cfg.TLS.KeyFile != "/path/to/key.pem" {
				t.Errorf("files not decoded: %+v", cfg.TLS)
			}
			if !cfg.TLS.Enabled || cfg.TLS.ClientAuth != tls.RequireAndVerifyClientCert {
				t.Errorf("defaults lost: %+v", cfg.TLS)
			}
			if err := cfg.TLS.Validate(); err != nil {
				t.Errorf("Validate: %v", err)
			}
		})
	}
}
