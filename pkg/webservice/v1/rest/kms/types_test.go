package kms

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestCoverage964_SecretValueUnmarshal(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want SecretValue
	}{
		{"null", `null`, nil},
		{"base64 string", `"aGVsbG8="`, SecretValue("hello")},
		{"plain string", `"not base64!"`, SecretValue("not base64!")},
		{"byte array", `[104,105]`, SecretValue("hi")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := SecretValue("previous")
			if err := v.UnmarshalJSON([]byte(tc.in)); err != nil {
				t.Fatalf("UnmarshalJSON(%s): %v", tc.in, err)
			}
			if !reflect.DeepEqual(v, tc.want) {
				t.Fatalf("UnmarshalJSON(%s) = %q, want %q", tc.in, v, tc.want)
			}
		})
	}

	for _, bad := range []string{`123`, `"unterminated`} {
		var v SecretValue
		if err := v.UnmarshalJSON([]byte(bad)); err == nil {
			t.Errorf("UnmarshalJSON(%s) returned no error", bad)
		}
	}
}

func TestCoverage964_SecretValueMarshal(t *testing.T) {
	cases := []struct {
		in   SecretValue
		want string
	}{
		{nil, `null`},
		{SecretValue("hi"), `"aGk="`},
	}
	for _, tc := range cases {
		got, err := json.Marshal(tc.in)
		if err != nil || string(got) != tc.want {
			t.Fatalf("Marshal(%q) = %s, %v; want %s", tc.in, got, err, tc.want)
		}
	}
}

func TestCoverage964_GenerateKeyRequestResolve(t *testing.T) {
	cases := []struct {
		name string
		in   GenerateKeyRequest
		alg  string
		use  []string
	}{
		{"no key spec", GenerateKeyRequest{Algorithm: "RSA-2048"}, "RSA-2048", nil},
		{"spec fills empty fields", GenerateKeyRequest{KeySpec: &KMSKeySpec{Algorithm: "ED25519", Usage: []string{"sign"}}}, "ED25519", []string{"sign"}},
		{"top level wins", GenerateKeyRequest{Algorithm: "RSA-4096", Usage: []string{"encrypt"}, KeySpec: &KMSKeySpec{Algorithm: "ED25519", Usage: []string{"sign"}}}, "RSA-4096", []string{"encrypt"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := tc.in
			req.Resolve()
			if req.Algorithm != tc.alg || !reflect.DeepEqual(req.Usage, tc.use) {
				t.Fatalf("Resolve() = %q %v, want %q %v", req.Algorithm, req.Usage, tc.alg, tc.use)
			}
		})
	}
}
