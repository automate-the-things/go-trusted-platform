package bmc

import (
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
)

// Identity is the bmc-local certificate identity block of a BMC entry. It
// carries the same fields and struct tags as the core's common.Identity so
// the YAML under `certificate:` is unchanged; pkg/bmc imports no core
// package (#2994), and the core converts at its boundary.
type Identity struct {
	ACME    *ACMEConfig                          `yaml:"acme" json:"acme" mapstructure:"acme"`
	SANS    *trustedca.CASubjectAlternativeNames `yaml:"sans" json:"sans" mapstructure:"sans"`
	Subject Subject                              `yaml:"subject" json:"subject" mapstructure:"subject"`
	Valid   int                                  `yaml:"valid" json:"valid" mapstructure:"valid"`
}

// Subject is the certificate subject of an Identity (the SDK's CASubject,
// the same type common.Identity carries).
type Subject = trustedca.CASubject

// ACMEConfig mirrors common.ACMEIdentityConfig field for field and tag for
// tag: challenge, authz-type, authz-value, renew and cross-sign.
type ACMEConfig struct {
	Challenge  string                         `yaml:"challenge" json:"challenge" mapstructure:"challenge"`
	AuthzType  string                         `yaml:"authz-type,omitempty" json:"authz_type,omitempty" mapstructure:"authz-type"`
	AuthzValue string                         `yaml:"authz-value,omitempty" json:"authz_value,omitempty" mapstructure:"authz-value"`
	Renew      int                            `yaml:"renew,omitempty" json:"renew,omitempty" mapstructure:"renew"`
	CrossSign  *trustedca.ACMECrossSignConfig `yaml:"cross-sign,omitempty" json:"cross_sign,omitempty" mapstructure:"cross-sign"`
}

// KeyConfig mirrors common.KeyConfig field for field and tag for tag: the
// key the BMC certificate is issued for.
type KeyConfig struct {
	CN                 string               `yaml:"cn,omitempty" json:"cn,omitempty" mapstructure:"cn"`
	Debug              bool                 `yaml:"debug,omitempty" json:"debug,omitempty" mapstructure:"debug"`
	Hash               string               `yaml:"hash,omitempty" json:"hash,omitempty" mapstructure:"hash"`
	KeyAlgorithm       string               `yaml:"algorithm,omitempty" json:"algorithm,omitempty" mapstructure:"algorithm"`
	Password           string               `yaml:"password,omitempty" json:"password,omitempty" mapstructure:"password" secret:"true"`
	PasswordCache      *PasswordCacheConfig `yaml:"password-cache,omitempty" json:"password_cache,omitempty" mapstructure:"password-cache"`
	PlatformPolicy     bool                 `yaml:"platform-policy,omitempty" json:"platform_policy,omitempty" mapstructure:"platform-policy"`
	SignatureAlgorithm string               `yaml:"signature-algorithm,omitempty" json:"signature_algorithm,omitempty" mapstructure:"signature-algorithm"`
	StoreType          string               `yaml:"store,omitempty" json:"store,omitempty" mapstructure:"store"`
	ECCConfig          *ECCConfig           `yaml:"ecc,omitempty" json:"ecc,omitempty" mapstructure:"ecc"`
	RSAConfig          *RSAConfig           `yaml:"rsa,omitempty" json:"rsa,omitempty" mapstructure:"rsa"`
	AESConfig          *AESConfig           `yaml:"aes,omitempty" json:"aes,omitempty" mapstructure:"aes"`
	Exportable         bool                 `yaml:"exportable,omitempty" json:"exportable,omitempty" mapstructure:"exportable"`
}

// ECCConfig mirrors common.ECCConfig.
type ECCConfig struct {
	Curve string `yaml:"curve" json:"curve" mapstructure:"curve"`
}

// RSAConfig mirrors common.RSAConfig.
type RSAConfig struct {
	KeySize int `yaml:"keysize" json:"keysize" mapstructure:"keysize"`
}

// AESConfig mirrors common.AESConfig.
type AESConfig struct {
	KeySize   int `yaml:"keysize" json:"keysize" mapstructure:"keysize"`
	NonceSize int `yaml:"nonce-size,omitempty" json:"nonce_size,omitempty" mapstructure:"nonce-size"`
}

// PasswordCacheConfig mirrors common.PasswordCacheConfig.
type PasswordCacheConfig struct {
	Enabled bool `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
	TTL     int  `yaml:"ttl,omitempty" json:"ttl,omitempty" mapstructure:"ttl"`
}
