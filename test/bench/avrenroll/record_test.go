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

package avrenroll

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testChainPEM returns a one-certificate PEM chain and its leaf.
func testChainPEM(t *testing.T) ([]byte, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(4242),
		Subject:      pkix.Name{CommonName: "avr-board-01"},
		NotBefore:    time.Unix(1_800_000_000, 0).UTC(),
		NotAfter:     time.Unix(1_800_086_400, 0).UTC(),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), leaf
}

// testFWHash is a well-formed fw_hash: the hex SHA-256 of an application
// flash image.
const testFWHash = "9c1d4f0e6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f"

// assertNothingWritten fails when dir holds anything: a refused or failed
// Write publishes no run and leaves no staging directory.
func assertNothingWritten(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	for _, e := range entries {
		t.Errorf("%s holds %q after a refused Write", dir, e.Name())
	}
}

// completeRecord returns a record with every required field set.
func completeRecord(t *testing.T) *RunRecord {
	t.Helper()
	chain, leaf := testChainPEM(t)
	return &RunRecord{
		Schema:            RunRecordSchema,
		PlatformCommit:    "e26688f647",
		BoardID:           "atmega4809-bench-01",
		CryptoTier:        "software",
		DeviceClass:       "avr",
		DICEDeviceID:      "3f2a",
		FWHash:            testFWHash,
		SecurityLevel:     "notSecure",
		AllowNotSecure:    true,
		OrderURL:          "https://127.0.0.1:8443/acme/order/1",
		Identifier:        "avr-board-01",
		CertificateSerial: leaf.SerialNumber.String(),
		Subject:           leaf.Subject.String(),
		NotBefore:         leaf.NotBefore,
		NotAfter:          leaf.NotAfter,
		Chain:             chain,
	}
}

func TestRunRecord_WriteWritesRunJSONAndChain(t *testing.T) {
	rec := completeRecord(t)
	runDir, err := rec.Write(t.TempDir())
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	chain, err := os.ReadFile(filepath.Join(runDir, ChainFile))
	if err != nil {
		t.Fatalf("read %s: %v", ChainFile, err)
	}
	if string(chain) != string(rec.Chain) {
		t.Fatalf("%s differs from the record's chain", ChainFile)
	}
	sum := sha256.Sum256(chain)

	raw, err := os.ReadFile(filepath.Join(runDir, RunFile))
	if err != nil {
		t.Fatalf("read %s: %v", RunFile, err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode %s: %v", RunFile, err)
	}
	if got["chain_sha256"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("chain_sha256 = %v, want the SHA-256 of %s", got["chain_sha256"], ChainFile)
	}
	if RunRecordSchema != 2 {
		t.Fatalf("RunRecordSchema = %d, want 2 (device_class added)", RunRecordSchema)
	}
	if got["device_class"] != "avr" {
		t.Fatalf("device_class = %v, want avr", got["device_class"])
	}
	if got["schema"] != float64(RunRecordSchema) {
		t.Fatalf("schema = %v, want %d", got["schema"], RunRecordSchema)
	}
	if got["allow_not_secure"] != true {
		t.Fatalf("allow_not_secure = %v, want true", got["allow_not_secure"])
	}
	for _, key := range []string{
		"platform_commit", "board_id", "crypto_tier", "device_class", "dice_device_id",
		"fw_hash", "security_level", "acme_order_url", "identifier",
		"certificate_serial", "subject", "not_before", "not_after",
	} {
		if s, _ := got[key].(string); s == "" {
			t.Errorf("%s: field %q missing or empty", RunFile, key)
		}
	}
	if _, ok := got["registry_device_id"]; ok {
		t.Errorf("registry_device_id present with no registry id set")
	}
	if _, ok := got["chain"]; ok {
		t.Errorf("the chain is a file, not a %s field", RunFile)
	}
}

func TestRunRecord_WriteKeepsAllowNotSecureFalse(t *testing.T) {
	rec := completeRecord(t)
	rec.AllowNotSecure = false
	rec.RegistryDeviceID = "dev-7"
	runDir, err := rec.Write(t.TempDir())
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(runDir, RunFile))
	if err != nil {
		t.Fatalf("read %s: %v", RunFile, err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode %s: %v", RunFile, err)
	}
	if v, ok := got["allow_not_secure"]; !ok || v != false {
		t.Fatalf("allow_not_secure = %v (present %v), want an explicit false", v, ok)
	}
	if got["registry_device_id"] != "dev-7" {
		t.Fatalf("registry_device_id = %v, want dev-7", got["registry_device_id"])
	}
}

func TestRunRecord_WriteRefusesEmptyRequiredField(t *testing.T) {
	cases := map[string]func(*RunRecord){
		"schema":             func(r *RunRecord) { r.Schema = 0 },
		"platform_commit":    func(r *RunRecord) { r.PlatformCommit = "" },
		"board_id":           func(r *RunRecord) { r.BoardID = "" },
		"crypto_tier":        func(r *RunRecord) { r.CryptoTier = "" },
		"device_class":       func(r *RunRecord) { r.DeviceClass = "" },
		"dice_device_id":     func(r *RunRecord) { r.DICEDeviceID = "" },
		"fw_hash":            func(r *RunRecord) { r.FWHash = "" },
		"security_level":     func(r *RunRecord) { r.SecurityLevel = "" },
		"acme_order_url":     func(r *RunRecord) { r.OrderURL = "" },
		"identifier":         func(r *RunRecord) { r.Identifier = "" },
		"certificate_serial": func(r *RunRecord) { r.CertificateSerial = "" },
		"subject":            func(r *RunRecord) { r.Subject = "" },
		"not_before":         func(r *RunRecord) { r.NotBefore = time.Time{} },
		"not_after":          func(r *RunRecord) { r.NotAfter = time.Time{} },
		"chain":              func(r *RunRecord) { r.Chain = nil },
	}
	for field, clear := range cases {
		t.Run(field, func(t *testing.T) {
			rec := completeRecord(t)
			clear(rec)
			dir := t.TempDir()
			_, err := rec.Write(dir)
			var missing ErrMissingField
			if !errors.As(err, &missing) || missing.Field != field {
				t.Fatalf("Write error = %v, want ErrMissingField{%q}", err, field)
			}
			assertNothingWritten(t, dir)
		})
	}
}

func TestRunRecord_WriteRefusesKeyMaterialInChain(t *testing.T) {
	rec := completeRecord(t)
	rec.Chain = append(rec.Chain, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}})...)
	dir := t.TempDir()
	_, err := rec.Write(dir)
	if !errors.Is(err, ErrChainNotCertificates) {
		t.Fatalf("Write error = %v, want ErrChainNotCertificates", err)
	}
	assertNothingWritten(t, dir)
}

func TestRunRecord_WriteRefusesLeafMismatch(t *testing.T) {
	rec := completeRecord(t)
	rec.CertificateSerial = "1"
	_, err := rec.Write(t.TempDir())
	if !errors.Is(err, ErrLeafMismatch) {
		t.Fatalf("Write error = %v, want ErrLeafMismatch", err)
	}
}

// TestRunRecord_SetIssuedFillsLeafFields checks that SetIssued copies the
// chain and takes the serial, subject and validity from its leaf, so the
// record Write accepts describes the issued certificate.
func TestRunRecord_SetIssuedFillsLeafFields(t *testing.T) {
	chain, leaf := testChainPEM(t)
	r := completeRecord(t)
	r.Chain, r.CertificateSerial, r.Subject = nil, "", ""
	r.NotBefore, r.NotAfter = time.Time{}, time.Time{}

	if err := r.SetIssued(chain); err != nil {
		t.Fatalf("SetIssued: %v", err)
	}
	if r.CertificateSerial != leaf.SerialNumber.String() {
		t.Errorf("CertificateSerial = %q, want %q", r.CertificateSerial, leaf.SerialNumber.String())
	}
	if r.Subject != leaf.Subject.String() {
		t.Errorf("Subject = %q, want %q", r.Subject, leaf.Subject.String())
	}
	if !r.NotBefore.Equal(leaf.NotBefore) || !r.NotAfter.Equal(leaf.NotAfter) {
		t.Errorf("validity = %v..%v, want %v..%v", r.NotBefore, r.NotAfter, leaf.NotBefore, leaf.NotAfter)
	}
	if string(r.Chain) != string(chain) {
		t.Error("Chain is not the issued chain")
	}
	if _, err := r.Write(t.TempDir()); err != nil {
		t.Fatalf("Write after SetIssued: %v", err)
	}
}

// TestRunRecord_SetIssuedRefusesBadChain checks that SetIssued refuses a
// chain that is empty or holds a non-certificate block, and leaves the
// record unchanged.
func TestRunRecord_SetIssuedRefusesBadChain(t *testing.T) {
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{1, 2, 3}})
	for name, chain := range map[string][]byte{
		"empty":       nil,
		"private key": keyPEM,
	} {
		t.Run(name, func(t *testing.T) {
			r := completeRecord(t)
			want := *r
			if err := r.SetIssued(chain); !errors.Is(err, ErrChainNotCertificates) {
				t.Fatalf("SetIssued error = %v, want ErrChainNotCertificates", err)
			}
			if r.CertificateSerial != want.CertificateSerial || string(r.Chain) != string(want.Chain) {
				t.Error("SetIssued changed the record on error")
			}
		})
	}
}

// TestRunRecord_WriteRefusesMalformedFWHash checks that fw_hash must decode
// to the 32-byte SHA-256 of the application flash.
func TestRunRecord_WriteRefusesMalformedFWHash(t *testing.T) {
	for name, fw := range map[string]string{
		"truncated":       "9c1d",
		"one nibble less": testFWHash[1:],
		"one byte more":   testFWHash + "00",
		"not hex":         "zz" + testFWHash[2:],
	} {
		t.Run(name, func(t *testing.T) {
			rec := completeRecord(t)
			rec.FWHash = fw
			dir := t.TempDir()
			if _, err := rec.Write(dir); !errors.Is(err, ErrInvalidFWHash) {
				t.Fatalf("Write error = %v, want ErrInvalidFWHash", err)
			}
			assertNothingWritten(t, dir)
		})
	}
}

// TestRunRecord_WriteRefusesTextOutsideCertificates checks that no byte of
// the chain outside a certificate (a credential in a pasted transcript, say)
// passes the check, wherever it sits.
func TestRunRecord_WriteRefusesTextOutsideCertificates(t *testing.T) {
	secret := []byte("password=hunter2\n")
	for name, mutate := range map[string]func([]byte) []byte{
		"before the first": func(c []byte) []byte { return append(append([]byte{}, secret...), c...) },
		"between two":      func(c []byte) []byte { return append(append(append([]byte{}, c...), secret...), c...) },
		"after the last":   func(c []byte) []byte { return append(append([]byte{}, c...), secret...) },
		"in PEM headers": func(c []byte) []byte {
			block, _ := pem.Decode(c)
			block.Headers = map[string]string{"Comment": "password=hunter2"}
			return pem.EncodeToMemory(block)
		},
		"a malformed block skipped": func(c []byte) []byte {
			return append([]byte("-----BEGIN NOTE-----\npassword=hunter2\n"), c...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			rec := completeRecord(t)
			rec.Chain = mutate(rec.Chain)
			dir := t.TempDir()
			if _, err := rec.Write(dir); !errors.Is(err, ErrChainNotCertificates) {
				t.Fatalf("Write error = %v, want ErrChainNotCertificates", err)
			}
			assertNothingWritten(t, dir)
		})
	}
}

// TestRunRecord_WritePublishesCanonicalPEM checks that chain.pem is the
// certificates re-encoded, not the input bytes, and chain_sha256 its hash.
func TestRunRecord_WritePublishesCanonicalPEM(t *testing.T) {
	rec := completeRecord(t)
	canonical := append([]byte{}, rec.Chain...)
	rec.Chain = append([]byte("\r\n  \n"), bytes.ReplaceAll(rec.Chain, []byte("\n"), []byte("\r\n"))...)
	runDir, err := rec.Write(t.TempDir())
	if err != nil {
		t.Fatalf("Write: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(runDir, ChainFile))
	if err != nil {
		t.Fatalf("read %s: %v", ChainFile, err)
	}
	if !bytes.Equal(got, canonical) {
		t.Fatalf("%s is not the canonical PEM of the certificates", ChainFile)
	}
	sum := sha256.Sum256(canonical)
	if rec.ChainSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("chain_sha256 = %s, want the SHA-256 of the canonical PEM", rec.ChainSHA256)
	}
}

// TestRunRecord_WritePublishesEachRunApart checks that two runs into one
// directory land in two run directories, each with its own pair.
func TestRunRecord_WritePublishesEachRunApart(t *testing.T) {
	dir := t.TempDir()
	first := completeRecord(t)
	second := completeRecord(t)
	second.BoardID = "atmega4809-bench-02"
	firstDir, err := first.Write(dir)
	if err != nil {
		t.Fatalf("first Write: %v", err)
	}
	secondDir, err := second.Write(dir)
	if err != nil {
		t.Fatalf("second Write: %v", err)
	}
	if firstDir == secondDir {
		t.Fatalf("both runs published to %s", firstDir)
	}
	for runDir, board := range map[string]string{firstDir: first.BoardID, secondDir: second.BoardID} {
		if filepath.Dir(runDir) != dir || !strings.HasPrefix(filepath.Base(runDir), runDirPrefix) {
			t.Fatalf("run directory %s is not a %s* entry of %s", runDir, runDirPrefix, dir)
		}
		raw, err := os.ReadFile(filepath.Join(runDir, RunFile))
		if err != nil {
			t.Fatalf("read %s: %v", RunFile, err)
		}
		var got RunRecord
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("decode %s: %v", RunFile, err)
		}
		if got.BoardID != board {
			t.Fatalf("%s board_id = %s, want %s", runDir, got.BoardID, board)
		}
	}
}

// TestRunRecord_WriteFailureKeepsTheEarlierRun checks that a write failing
// after chain.pem is staged publishes nothing, leaves no staging directory,
// and leaves an earlier run as it was.
func TestRunRecord_WriteFailureKeepsTheEarlierRun(t *testing.T) {
	dir := t.TempDir()
	earlier := completeRecord(t)
	earlierDir, err := earlier.Write(dir)
	if err != nil {
		t.Fatalf("earlier Write: %v", err)
	}
	before, err := os.ReadFile(filepath.Join(earlierDir, ChainFile))
	if err != nil {
		t.Fatalf("read %s: %v", ChainFile, err)
	}

	prev := writeFile
	t.Cleanup(func() { writeFile = prev })
	writeFile = func(path string, data []byte) error {
		if filepath.Base(path) == RunFile {
			return errors.New("disk full")
		}
		return prev(path, data)
	}
	if _, err := completeRecord(t).Write(dir); err == nil {
		t.Fatal("Write succeeded with run.json failing")
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(earlierDir) {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("%s holds %v, want only the earlier run", dir, names)
	}
	after, err := os.ReadFile(filepath.Join(earlierDir, ChainFile))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("the earlier run's %s changed (err %v)", ChainFile, err)
	}
}
