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

package main

import (
	"errors"
	"testing"

	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestParseEnum(t *testing.T) {
	values := map[string]int32{"COLOR_UNSPECIFIED": 0, "COLOR_RED": 1, "COLOR_DARK_RED": 2}
	errInvalid := errors.New("invalid color")

	tests := []struct {
		input string
		want  protoreflect.EnumNumber
		err   error
	}{
		{"red", 1, nil},
		{"RED", 1, nil},
		{"dark_red", 2, nil},
		{"color_red", 1, nil},
		{"COLOR_DARK_RED", 2, nil},
		{"unspecified", 0, nil},
		{"blue", 0, errInvalid},
		{"", 0, errInvalid},
		{"red ", 0, errInvalid},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := parseEnum[protoreflect.EnumNumber](tt.input, values, "COLOR_", errInvalid)
			if got != tt.want || !errors.Is(err, tt.err) {
				t.Errorf("parseEnum(%q) = %d, %v; want %d, %v", tt.input, got, err, tt.want, tt.err)
			}
		})
	}
}

// Every parser refuses a name its enum does not have, with the error of its
// own field.
func TestEnumParsersRefuseAnUnknownName(t *testing.T) {
	tests := []struct {
		name  string
		parse func(string) (int32, error)
		want  error
	}{
		{"service type", func(s string) (int32, error) { v, err := parseServiceType(s); return int32(v), err }, &InvalidServiceTypeError{Input: "bogus"}},
		{"record type", func(s string) (int32, error) { v, err := parseRecordType(s); return int32(v), err }, &InvalidRecordTypeError{Input: "bogus"}},
		{"key algorithm", func(s string) (int32, error) { v, err := parseKeyAlgorithm(s); return int32(v), err }, &InvalidInputError{Field: "algorithm", Reason: "unknown key algorithm: bogus"}},
		{"revocation reason", func(s string) (int32, error) { v, err := parseRevocationReason(s); return int32(v), err }, &InvalidInputError{Field: "reason", Reason: "unknown revocation reason: bogus"}},
		{"KMS key algorithm", func(s string) (int32, error) { v, err := parseKMSKeyAlgorithm(s); return int32(v), err }, &InvalidInputError{Field: "algorithm", Reason: "unknown KMS key algorithm: bogus"}},
		{"hash algorithm", func(s string) (int32, error) { v, err := parseHashAlgorithm(s); return int32(v), err }, &InvalidInputError{Field: "hashAlgorithm", Reason: "unknown hash algorithm: bogus"}},
		{"PCR bank", func(s string) (int32, error) { v, err := parsePCRBank(s); return int32(v), err }, &InvalidPCRBankError{Input: "bogus"}},
		{"device role", func(s string) (int32, error) { v, err := parseDeviceRole(s); return int32(v), err }, &InvalidDeviceRoleError{Input: "bogus"}},
		{"bundle mode", func(s string) (int32, error) { v, err := parseBundleMode(s); return int32(v), err }, &InvalidBundleModeError{Input: "bogus"}},
		{"EK algorithm", func(s string) (int32, error) { v, err := parseEKAlgorithm(s); return int32(v), err }, &InvalidEKAlgorithmError{Input: "bogus"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.parse("bogus")
			if got != 0 || err == nil || err.Error() != tt.want.Error() {
				t.Errorf("parse = %d, %v; want 0, %v", got, err, tt.want)
			}
		})
	}
}
