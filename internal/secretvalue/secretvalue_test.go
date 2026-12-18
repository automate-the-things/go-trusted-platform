package secretvalue

import (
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
	if Empty(v) {
		t.Fatal("Empty reported true for a sealed value")
	}
}

func TestEmpty(t *testing.T) {
	if !Empty(nil) {
		t.Fatal("Empty(nil) = false")
	}
	v, err := NewLiteral(nil)
	if err != nil {
		t.Fatalf("NewLiteral(nil): %v", err)
	}
	if !Empty(v) {
		t.Fatal("Empty(empty literal) = false")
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
