// Package seedtrust holds the kernel parameter that names the public key a node
// checks its seed against, and the check of a key against it. The parameter
// carries digests of the key, not the key: it is part of the signed UKI command
// line, so the firmware measures it.
package seedtrust

import (
	"bytes"
	"crypto"
	_ "crypto/sha256" // links crypto.SHA256
	_ "crypto/sha512" // links crypto.SHA384
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// Param is the kernel parameter:
// platform_seed_trust=<hash>:<hex>[,<hash>:<hex>].
const Param = "platform_seed_trust"

const (
	// maxKeys is the number of keys of a hybrid seed.
	maxKeys = 2
	// maxKeyFileSize bounds ReadKeyFile. Two ML-DSA-87 keys in PEM are under
	// 8 KiB.
	maxKeyFileSize = 64 << 10

	pemBegin         = "-----BEGIN "
	pemTypePublicKey = "PUBLIC KEY"
)

var (
	// ErrNoMeasuredKey is a command line without the parameter, or a check
	// against a pin that names no key.
	ErrNoMeasuredKey = errors.New("seedtrust: no seed trust key is measured")
	// ErrDuplicateParam is a command line with the parameter more than once.
	ErrDuplicateParam = errors.New("seedtrust: " + Param + " appears more than once on the kernel command line")
)

// MalformedPinError is a parameter value, or a pin, that is not one or two
// different digests in the parameter's format.
type MalformedPinError struct {
	Reason string
}

func (e *MalformedPinError) Error() string {
	return "seedtrust: malformed " + Param + ": " + e.Reason
}

// UnsupportedHashError is a hash the parameter has no identifier for.
type UnsupportedHashError struct {
	Hash crypto.Hash
}

func (e *UnsupportedHashError) Error() string {
	return fmt.Sprintf("seedtrust: hash %v is not supported", e.Hash)
}

// KeyMismatchError is a set of keys that is not the pinned one.
type KeyMismatchError struct {
	// Pinned and Given count the keys on each side, Matched the pinned digests
	// that one of the given keys has.
	Pinned, Given, Matched int
}

func (e *KeyMismatchError) Error() string {
	return fmt.Sprintf("seedtrust: the seed's keys are not the measured ones: %d pinned, %d given, %d matched", e.Pinned, e.Given, e.Matched)
}

// KeyFileError is a file that does not hold one or two public keys in PEM.
type KeyFileError struct {
	Path   string
	Reason string
	Err    error
}

func (e *KeyFileError) Error() string {
	msg := fmt.Sprintf("seedtrust: key file %s: %s", e.Path, e.Reason)
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *KeyFileError) Unwrap() error { return e.Err }

// Digest is the digest of one key's DER SubjectPublicKeyInfo.
type Digest struct {
	Alg crypto.Hash
	Sum []byte
}

// DigestOfSPKI hashes a DER SubjectPublicKeyInfo with SHA-256 or SHA-384.
func DigestOfSPKI(alg crypto.Hash, spki []byte) (Digest, error) {
	if hashID(alg) == "" {
		return Digest{}, &UnsupportedHashError{Hash: alg}
	}
	h := alg.New()
	h.Write(spki)
	return Digest{Alg: alg, Sum: h.Sum(nil)}, nil
}

// Pin is the digests of the keys a seed is checked against: one, or two for a
// hybrid seed.
type Pin []Digest

// ParsePin reads the value of the parameter. The hexadecimal digits are lower
// case, so that a pin has one spelling and one measurement.
func ParsePin(value string) (Pin, error) {
	var pin Pin
	// One field more than a pin may have is enough to refuse it.
	for _, field := range strings.SplitN(value, ",", maxKeys+1) {
		id, digits, _ := strings.Cut(field, ":")
		alg, ok := hashByID(id)
		if !ok {
			return nil, &MalformedPinError{Reason: "a digest starts with neither sha256: nor sha384:"}
		}
		sum, err := hex.DecodeString(digits)
		if err != nil || hex.EncodeToString(sum) != digits {
			return nil, &MalformedPinError{Reason: "a digest is not lower-case hexadecimal"}
		}
		pin = append(pin, Digest{Alg: alg, Sum: sum})
	}
	if err := pin.validate(); err != nil {
		return nil, err
	}
	return pin, nil
}

// FromCmdline reads the pin from a kernel command line. It fails with
// ErrNoMeasuredKey when the parameter is absent, ErrDuplicateParam when it
// appears more than once and *MalformedPinError when its value is no pin.
func FromCmdline(cmdline string) (Pin, error) {
	var value string
	found := false
	for _, field := range strings.Fields(cmdline) {
		key, v, _ := strings.Cut(field, "=")
		if key != Param {
			continue
		}
		if found {
			return nil, ErrDuplicateParam
		}
		found, value = true, v
	}
	if !found {
		return nil, ErrNoMeasuredKey
	}
	return ParsePin(value)
}

// Arg renders the pin as the kernel parameter. FromCmdline refuses the result
// for a pin that is not valid, the empty one included.
func (p Pin) Arg() string {
	fields := make([]string, len(p))
	for i, d := range p {
		fields[i] = hashID(d.Alg) + ":" + hex.EncodeToString(d.Sum)
	}
	return Param + "=" + strings.Join(fields, ",")
}

// Check accepts the DER SubjectPublicKeyInfos of a seed's keys, in any order,
// only when each digest of the pin matches one of them and none is left over.
// Any other set of keys is a *KeyMismatchError.
func (p Pin) Check(spkis ...[]byte) error {
	if len(p) == 0 {
		return ErrNoMeasuredKey
	}
	if err := p.validate(); err != nil {
		return err
	}
	used := make([]bool, len(spkis))
	matched := 0
	for _, want := range p {
		for i, spki := range spkis {
			if used[i] {
				continue
			}
			got, err := DigestOfSPKI(want.Alg, spki)
			if err != nil {
				return err
			}
			if subtle.ConstantTimeCompare(got.Sum, want.Sum) == 1 {
				used[i] = true
				matched++
				break
			}
		}
	}
	// The same key given twice would answer for two digests of different hashes.
	if matched != len(p) || len(spkis) != len(p) || repeats(spkis) {
		return &KeyMismatchError{Pinned: len(p), Given: len(spkis), Matched: matched}
	}
	return nil
}

// validate refuses a pin that is not one or two different digests, each of the
// length of its hash.
func (p Pin) validate() error {
	if len(p) == 0 || len(p) > maxKeys {
		return &MalformedPinError{Reason: "it does not hold one or two digests"}
	}
	sums := make([][]byte, len(p))
	for i, d := range p {
		if hashID(d.Alg) == "" {
			return &UnsupportedHashError{Hash: d.Alg}
		}
		if len(d.Sum) != d.Alg.Size() {
			return &MalformedPinError{Reason: fmt.Sprintf("a digest is %d bytes, %v needs %d", len(d.Sum), d.Alg, d.Alg.Size())}
		}
		sums[i] = d.Sum
	}
	if repeats(sums) {
		return &MalformedPinError{Reason: "it holds one digest twice"}
	}
	return nil
}

// ReadKeyFile reads the DER SubjectPublicKeyInfo of each public key in a PEM
// file: one, or two for a hybrid seed. Anything else in the file is refused, so
// a damaged half of a hybrid is not passed over. Errors are *KeyFileError.
func ReadKeyFile(path string) (spkis [][]byte, err error) {
	rest, err := readBounded(path)
	if err != nil {
		return nil, err
	}
	fail := func(reason string, err error) ([][]byte, error) {
		return nil, &KeyFileError{Path: path, Reason: reason, Err: err}
	}
	for rest = bytes.TrimSpace(rest); len(rest) > 0; rest = bytes.TrimSpace(rest) {
		block, after := pem.Decode(rest)
		if block == nil {
			return fail("it holds something that is not a PEM block", nil)
		}
		// pem.Decode skips what it cannot read in front of a block.
		read := rest[:len(rest)-len(after)]
		if !bytes.HasPrefix(read, []byte(pemBegin)) || bytes.Count(read, []byte(pemBegin)) != 1 {
			return fail("it holds something that is not a PEM block", nil)
		}
		if block.Type != pemTypePublicKey {
			return fail("it holds a PEM block that is not a "+pemTypePublicKey, nil)
		}
		if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
			return fail("it holds a public key that cannot be read", err)
		}
		spkis = append(spkis, block.Bytes)
		rest = after
	}
	if len(spkis) == 0 || len(spkis) > maxKeys {
		return fail(fmt.Sprintf("it holds %d public keys, not one or two", len(spkis)), nil)
	}
	if repeats(spkis) {
		return fail("it holds one public key twice", nil)
	}
	return spkis, nil
}

// readBounded reads a regular file of at most maxKeyFileSize bytes.
func readBounded(path string) (data []byte, err error) {
	// O_NONBLOCK so that a FIFO does not block the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, &KeyFileError{Path: path, Reason: "it cannot be opened", Err: err}
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			data, err = nil, &KeyFileError{Path: path, Reason: "it cannot be closed", Err: cerr}
		}
	}()
	info, err := f.Stat()
	if err != nil {
		return nil, &KeyFileError{Path: path, Reason: "it cannot be read", Err: err}
	}
	if !info.Mode().IsRegular() {
		return nil, &KeyFileError{Path: path, Reason: "it is not a regular file"}
	}
	data, err = io.ReadAll(io.LimitReader(f, maxKeyFileSize+1))
	if err != nil {
		return nil, &KeyFileError{Path: path, Reason: "it cannot be read", Err: err}
	}
	if len(data) > maxKeyFileSize {
		return nil, &KeyFileError{Path: path, Reason: fmt.Sprintf("it is larger than %d bytes", maxKeyFileSize)}
	}
	return data, nil
}

// repeats reports whether two of the values are equal.
func repeats(values [][]byte) bool {
	for i, a := range values {
		for _, b := range values[i+1:] {
			if bytes.Equal(a, b) {
				return true
			}
		}
	}
	return false
}

// hashID is the identifier of a hash in the parameter, "" for one it has none
// for.
func hashID(alg crypto.Hash) string {
	switch alg {
	case crypto.SHA256:
		return "sha256"
	case crypto.SHA384:
		return "sha384"
	default:
		return ""
	}
}

func hashByID(id string) (crypto.Hash, bool) {
	switch id {
	case "sha256":
		return crypto.SHA256, true
	case "sha384":
		return crypto.SHA384, true
	default:
		return 0, false
	}
}
