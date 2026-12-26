package secretvalue

import (
	"errors"
	"strings"
	"testing"
)

func TestNewLiteral_SealsValue(t *testing.T) {
	v, err := NewLiteral([]byte("123456"))
	if err != nil {
		t.Fatalf("NewLiteral: %v", err)
	}
	if !Equal(v, []byte("123456")) {
		t.Fatal("sealed value != 123456")
	}
	if Equal(v, []byte("12345")) || Equal(v, nil) || !Equal(nil, nil) {
		t.Fatal("Equal matched the wrong plaintext")
	}
	if empty, err := Empty(v); err != nil || empty {
		t.Fatalf("Empty(sealed value) = %v, %v; want false, nil", empty, err)
	}
}

func TestEmpty(t *testing.T) {
	if empty, err := Empty(nil); err != nil || !empty {
		t.Fatalf("Empty(nil) = %v, %v; want true, nil", empty, err)
	}
	v, err := NewLiteral(nil)
	if err != nil {
		t.Fatalf("NewLiteral(nil): %v", err)
	}
	if empty, err := Empty(v); err != nil || !empty {
		t.Fatalf("Empty(empty literal) = %v, %v; want true, nil", empty, err)
	}
}

// TestEmptyAgreesWithPassword: a value is empty exactly when Password returns
// none, and one that cannot be read is an error of both.
func TestEmptyAgreesWithPassword(t *testing.T) {
	resolvedEmpty, err := NewLiteral(nil)
	if err != nil {
		t.Fatalf("NewLiteral(nil): %v", err)
	}
	resolvedEmpty.Raw = "credential://empty"
	for name, v := range map[string]*SecretValue{
		"never resolved": {Raw: "from-config"},
		"zero":           {},
		"resolved empty": resolvedEmpty,
	} {
		pw, err := Password(v)
		if err != nil {
			t.Fatalf("%s: Password: %v", name, err)
		}
		if empty, err := Empty(v); err != nil || empty != (pw == nil) {
			t.Errorf("%s: Empty = %v, %v; Password is nil: %v", name, empty, err, pw == nil)
		}
	}

	// A copy outlives the enclave its original cleared, so it cannot be read.
	original, err := NewLiteral([]byte("s3cret"))
	if err != nil {
		t.Fatalf("NewLiteral: %v", err)
	}
	unreadable := *original
	original.Clear()
	if _, err := Password(&unreadable); err == nil {
		t.Fatal("Password(unreadable) = nil error")
	}
	empty, err := Empty(&unreadable)
	if err == nil || empty {
		t.Fatalf("Empty(unreadable) = %v, %v; want false and an error", empty, err)
	}
	if strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("the error carries the secret: %v", err)
	}
}

func TestPassword(t *testing.T) {
	pw, err := Password(nil)
	if err != nil || pw != nil {
		t.Fatalf("Password(nil) = %v, %v; want nil, nil", pw, err)
	}

	v, err := NewLiteral([]byte("s3cret"))
	if err != nil {
		t.Fatalf("NewLiteral: %v", err)
	}
	pw, err = Password(v)
	if err != nil || pw == nil {
		t.Fatalf("Password(literal) = %v, %v", pw, err)
	}
	if string(pw.Bytes()) != "s3cret" {
		t.Fatalf("password bytes = %q", pw.Bytes())
	}

	// A never-resolved value (no Strategy) carries its plaintext in Raw.
	pw, err = Password(&SecretValue{Raw: "from-config"})
	if err != nil || pw == nil {
		t.Fatalf("Password(raw) = %v, %v", pw, err)
	}
	if string(pw.Bytes()) != "from-config" {
		t.Fatalf("raw password bytes = %q", pw.Bytes())
	}

	// A resolved empty value is a genuine empty password, never its Raw.
	empty, err := NewLiteral(nil)
	if err != nil {
		t.Fatalf("NewLiteral(nil): %v", err)
	}
	empty.Raw = "credential://empty"
	pw, err = Password(empty)
	if err != nil || pw != nil {
		t.Fatalf("Password(resolved empty) = %v, %v; want nil, nil", pw, err)
	}
}

// A reference that was never resolved is an error of both Password and Empty,
// never the password; a plaintext that only contains "://" is still one.
func TestUnresolvedReference(t *testing.T) {
	for _, raw := range []string{"kms://alias/owner", "credential://owner", "literal://s3cret"} {
		v := &SecretValue{Raw: raw}
		pw, err := Password(v)
		if !errors.Is(err, ErrUnresolvedReference) || pw != nil {
			t.Fatalf("Password(%q) = %v, %v; want ErrUnresolvedReference", raw, pw, err)
		}
		if strings.Contains(err.Error(), raw) {
			t.Fatalf("the error carries the reference: %v", err)
		}
		if empty, err := Empty(v); !errors.Is(err, ErrUnresolvedReference) || empty {
			t.Fatalf("Empty(%q) = %v, %v; want false and ErrUnresolvedReference", raw, empty, err)
		}
	}
	for _, raw := range []string{"://x", "1a://x", "p@ss://x"} {
		pw, err := Password(&SecretValue{Raw: raw})
		if err != nil || pw == nil || string(pw.Bytes()) != raw {
			t.Fatalf("Password(%q) = %v, %v; want the plaintext", raw, pw, err)
		}
	}
}
