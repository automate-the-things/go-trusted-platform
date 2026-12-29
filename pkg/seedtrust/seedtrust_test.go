package seedtrust

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func classicSPKI(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	return spki
}

func pqSPKI(t *testing.T) []byte {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	return spki
}

func pinOf(t *testing.T, alg crypto.Hash, spkis ...[]byte) Pin {
	t.Helper()
	var pin Pin
	for _, spki := range spkis {
		d, err := DigestOfSPKI(alg, spki)
		require.NoError(t, err)
		pin = append(pin, d)
	}
	return pin
}

func requireMismatch(t *testing.T, err error, want KeyMismatchError) {
	t.Helper()
	var mismatch *KeyMismatchError
	require.ErrorAs(t, err, &mismatch)
	assert.Equal(t, want, *mismatch)
}

func TestPinArgRoundTrip(t *testing.T) {
	classic, pq := classicSPKI(t), pqSPKI(t)
	for _, alg := range []crypto.Hash{crypto.SHA256, crypto.SHA384} {
		for name, spkis := range map[string][][]byte{"one key": {classic}, "two keys": {classic, pq}} {
			t.Run(alg.String()+" "+name, func(t *testing.T) {
				pin := pinOf(t, alg, spkis...)
				got, err := FromCmdline("ro quiet " + pin.Arg() + " console=ttyS0\n")
				require.NoError(t, err)
				assert.Equal(t, pin, got)
				assert.Equal(t, pin.Arg(), got.Arg())
				assert.NoError(t, got.Check(spkis...))
			})
		}
	}

	// The format itself, on the digests FIPS 180-4 gives for "abc".
	assert.Equal(t, "platform_seed_trust="+
		"sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad,"+
		"sha384:cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
		append(pinOf(t, crypto.SHA256, []byte("abc")), pinOf(t, crypto.SHA384, []byte("abc"))...).Arg())

	_, err := DigestOfSPKI(crypto.SHA1, classic)
	var unsupported *UnsupportedHashError
	require.ErrorAs(t, err, &unsupported)
	assert.Equal(t, crypto.SHA1, unsupported.Hash)
}

func TestCheckNeedsEveryKeyOfTheHybrid(t *testing.T) {
	classic, pq, third := classicSPKI(t), pqSPKI(t), classicSPKI(t)
	pin := pinOf(t, crypto.SHA256, classic, pq)

	require.NoError(t, pin.Check(classic, pq))
	require.NoError(t, pin.Check(pq, classic), "the order of the keys does not matter")

	requireMismatch(t, pin.Check(classic), KeyMismatchError{Pinned: 2, Given: 1, Matched: 1})
	requireMismatch(t, pin.Check(pq), KeyMismatchError{Pinned: 2, Given: 1, Matched: 1})
	requireMismatch(t, pin.Check(classic, third), KeyMismatchError{Pinned: 2, Given: 2, Matched: 1})
	requireMismatch(t, pin.Check(classic, classic), KeyMismatchError{Pinned: 2, Given: 2, Matched: 1})
	requireMismatch(t, pin.Check(classic, pq, third), KeyMismatchError{Pinned: 2, Given: 3, Matched: 2})

	one := pinOf(t, crypto.SHA256, classic)
	requireMismatch(t, one.Check(classic, pq), KeyMismatchError{Pinned: 1, Given: 2, Matched: 1})

	// Two hashes of one key are not two keys.
	twice := append(pinOf(t, crypto.SHA256, classic), pinOf(t, crypto.SHA384, classic)...)
	requireMismatch(t, twice.Check(classic), KeyMismatchError{Pinned: 2, Given: 1, Matched: 1})
	requireMismatch(t, twice.Check(classic, classic), KeyMismatchError{Pinned: 2, Given: 2, Matched: 2})
}

func TestFromCmdlineRefusesDuplicateAndMalformed(t *testing.T) {
	classic, pq := classicSPKI(t), pqSPKI(t)
	arg := pinOf(t, crypto.SHA256, classic).Arg()
	for name, cmdline := range map[string]string{
		"same value twice":       arg + " ro " + arg,
		"another value":          arg + " " + pinOf(t, crypto.SHA256, pq).Arg(),
		"second without a value": arg + " " + Param,
		"first malformed":        Param + "=x " + arg,
	} {
		t.Run(name, func(t *testing.T) {
			pin, err := FromCmdline(cmdline)
			require.ErrorIs(t, err, ErrDuplicateParam)
			assert.Nil(t, pin)
		})
	}

	a, b, c := strings.Repeat("a1", 32), strings.Repeat("b2", 32), strings.Repeat("c3", 32)
	for name, value := range map[string]string{
		"empty":                "",
		"no hash":              a,
		"empty hash":           ":" + a,
		"unknown hash":         "sha1:" + strings.Repeat("a1", 20),
		"upper-case hash":      "SHA256:" + a,
		"no digest":            "sha256:",
		"not hexadecimal":      "sha256:" + strings.Repeat("zz", 32),
		"odd digits":           "sha256:" + a[1:],
		"upper-case digest":    "sha256:" + strings.ToUpper(a),
		"short digest":         "sha256:" + a[2:],
		"digest of other hash": "sha384:" + a,
		"trailing comma":       "sha256:" + a + ",",
		"leading comma":        ",sha256:" + a,
		"second malformed":     "sha256:" + a + ",sha256:" + b[2:],
		"one digest twice":     "sha256:" + a + ",sha256:" + a,
		"three digests":        "sha256:" + a + ",sha256:" + b + ",sha256:" + c,
		"quoted":               `"sha256:` + a + `"`,
	} {
		t.Run(name, func(t *testing.T) {
			pin, err := FromCmdline("ro " + Param + "=" + value + " quiet")
			var malformed *MalformedPinError
			require.ErrorAs(t, err, &malformed)
			assert.Nil(t, pin)
		})
	}

	_, err := FromCmdline("ro " + Param)
	var malformed *MalformedPinError
	require.ErrorAs(t, err, &malformed, "the parameter without a value is not an absent one")
}

func TestFromCmdlineNoKey(t *testing.T) {
	other := strings.TrimPrefix(pinOf(t, crypto.SHA256, classicSPKI(t)).Arg(), Param)
	for _, cmdline := range []string{"", "\n", "ro quiet", "x" + Param + other, Param + "x" + other, "a=" + Param + other} {
		pin, err := FromCmdline(cmdline)
		require.ErrorIs(t, err, ErrNoMeasuredKey, "%q", cmdline)
		assert.Nil(t, pin)
	}

	// A pin that names no key accepts nothing, not even no key.
	require.ErrorIs(t, Pin(nil).Check(), ErrNoMeasuredKey)
	require.ErrorIs(t, Pin{}.Check(classicSPKI(t)), ErrNoMeasuredKey)
}

func TestCheckRefusesOtherKey(t *testing.T) {
	key, other := classicSPKI(t), classicSPKI(t)
	for _, alg := range []crypto.Hash{crypto.SHA256, crypto.SHA384} {
		pin := pinOf(t, alg, key)
		require.NoError(t, pin.Check(key))
		requireMismatch(t, pin.Check(other), KeyMismatchError{Pinned: 1, Given: 1})
		requireMismatch(t, pin.Check(), KeyMismatchError{Pinned: 1})
		requireMismatch(t, pin.Check(nil), KeyMismatchError{Pinned: 1, Given: 1})
	}

	// A pin that was not parsed is held to the same rules.
	full := pinOf(t, crypto.SHA256, key)
	var malformed *MalformedPinError
	require.ErrorAs(t, Pin{{Alg: crypto.SHA256, Sum: full[0].Sum[:8]}}.Check(key), &malformed)
	require.ErrorAs(t, Pin{full[0], full[0]}.Check(key, key), &malformed)
	var unsupported *UnsupportedHashError
	require.ErrorAs(t, Pin{{Alg: crypto.SHA1, Sum: make([]byte, 20)}}.Check(key), &unsupported)
}

func TestReadKeyFile(t *testing.T) {
	classic, pq, third := classicSPKI(t), pqSPKI(t), classicSPKI(t)
	block := func(kind string, der []byte) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}))
	}
	public := func(der []byte) string { return block("PUBLIC KEY", der) }
	write := func(t *testing.T, content string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "seed.pem")
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	requireRefused := func(t *testing.T, path string) *KeyFileError {
		t.Helper()
		spkis, err := ReadKeyFile(path)
		var refused *KeyFileError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, path, refused.Path)
		assert.Nil(t, spkis)
		return refused
	}

	for name, tc := range map[string]struct {
		content string
		want    [][]byte
	}{
		"one key":           {public(classic), [][]byte{classic}},
		"post-quantum key":  {public(pq), [][]byte{pq}},
		"hybrid":            {public(classic) + "\n" + public(pq) + "\n", [][]byte{classic, pq}},
		"at the size limit": {public(classic) + strings.Repeat("\n", maxKeyFileSize-len(public(classic))), [][]byte{classic}},
	} {
		t.Run(name, func(t *testing.T) {
			spkis, err := ReadKeyFile(write(t, tc.content))
			require.NoError(t, err)
			assert.Equal(t, tc.want, spkis)
		})
	}

	damaged := strings.Replace(public(pq), "\n", "\n!", 1)
	for name, content := range map[string]string{
		"empty":                    "",
		"no PEM":                   "not a key",
		"private key":              block("PRIVATE KEY", classic),
		"certificate":              block("CERTIFICATE", classic),
		"not a public key":         public([]byte("not a key")),
		"trailing DER":             public(append(bytes.Clone(classic), 0)),
		"damaged first half":       damaged + public(classic),
		"damaged second half":      public(classic) + damaged,
		"text in front of a block": "text\n" + public(classic),
		"text after a block":       public(classic) + "text",
		"one key twice":            public(classic) + public(classic),
		"three keys":               public(classic) + public(pq) + public(third),
		"over the size limit":      public(classic) + strings.Repeat("\n", maxKeyFileSize-len(public(classic))+1),
	} {
		t.Run(name, func(t *testing.T) {
			requireRefused(t, write(t, content))
		})
	}

	t.Run("missing", func(t *testing.T) {
		refused := requireRefused(t, filepath.Join(t.TempDir(), "absent.pem"))
		assert.ErrorIs(t, refused, os.ErrNotExist)
	})
	t.Run("directory", func(t *testing.T) {
		assert.Equal(t, "it is not a regular file", requireRefused(t, t.TempDir()).Reason)
	})
	t.Run("FIFO", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "fifo")
		require.NoError(t, syscall.Mkfifo(path, 0o600))
		done := make(chan error, 1)
		go func() {
			_, err := ReadKeyFile(path)
			done <- err
		}()
		select {
		case err := <-done:
			var refused *KeyFileError
			require.ErrorAs(t, err, &refused)
			assert.Equal(t, "it is not a regular file", refused.Reason)
		case <-time.After(10 * time.Second):
			t.Fatal("ReadKeyFile blocks on a FIFO")
		}
	})
}
