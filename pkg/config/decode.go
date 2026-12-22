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

package config

import (
	"reflect"
	"strconv"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/secret"
)

// DecodeHook is the viper decode option every platform configuration loader
// uses, so platformd, a configuration reload and gatewayd decode the same
// YAML the same way:
//
//   - TextUnmarshaler types (netip.Addr, netip.Prefix, custom enums),
//   - durations ("30s") and comma-separated lists,
//   - secret fields (secret.SecretValue — a CA or TPM key password), see
//     StringToSecretValueHookFunc.
func DecodeHook() viper.DecoderConfigOption {
	return viper.DecodeHook(mapstructure.ComposeDecodeHookFunc(
		mapstructure.TextUnmarshallerHookFunc(),
		mapstructure.StringToTimeDurationHookFunc(),
		mapstructure.StringToSliceHookFunc(","),
		StringToSecretValueHookFunc,
	))
}

var secretValueType = reflect.TypeOf(secret.SecretValue{})

// StringToSecretValueHookFunc decodes a scalar string into a
// secret.SecretValue field — a literal password or a reference such as
// "kms://ca/root/keys/0/password?ensure=true" — storing it unresolved in Raw.
//
// go-xkms v0.17 holds key passwords as a SecretValue so the plaintext lives in
// a protected enclave, not a Go string. SecretValue decodes from YAML itself,
// but viper decodes through mapstructure, which knows nothing of that and
// refuses a string for a struct; platformd then fails to load a configuration
// with any key password in it. This hook gives mapstructure the behaviour
// SecretValue's YAML decoder already has (go-xkms applies the same hook in its
// own loader). Resolution into the enclave happens afterwards, in
// App.ProcessSecrets, whose secret walker resolves SecretValue fields and
// refuses to start on any it cannot resolve — so a reference never reaches a
// key as its literal password.
//
// An integer scalar decodes as its decimal string: a PKCS#11 PIN written
// unquoted (pin: 123456) loaded into the plain string field it was before
// go-xkms made it a SecretValue (#2735), and still loads.
func StringToSecretValueHookFunc(from, to reflect.Type, data any) (any, error) {
	var raw string
	switch from.Kind() {
	case reflect.String:
		raw, _ = data.(string)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		raw = strconv.FormatInt(reflect.ValueOf(data).Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		raw = strconv.FormatUint(reflect.ValueOf(data).Uint(), 10)
	default:
		return data, nil
	}
	switch to {
	case secretValueType:
		return secret.SecretValue{Raw: raw}, nil
	case reflect.PointerTo(secretValueType):
		return &secret.SecretValue{Raw: raw}, nil
	}
	return data, nil
}
