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

//go:build kubernetes

package kube

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"
)

// execTestEnd is the end of the leaf certificate, stated in a zone that is not
// UTC. The issuer's certificate ends later.
var execTestEnd = time.Date(2031, 3, 5, 17, 30, 20, 0, time.FixedZone("", -8*60*60))

// execTestPair makes a client certificate, its issuer's certificate after it,
// and its key, all in PEM.
func execTestPair(t *testing.T) (chain, key []byte) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	sign := func(template, parent *x509.Certificate, public *ecdsa.PublicKey, signer *ecdsa.PrivateKey) []byte {
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	issuerKey, leafKey := newKey(), newKey()
	issuer := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "issuer"},
		NotBefore:             execTestEnd.Add(-48 * time.Hour),
		NotAfter:              execTestEnd.Add(48 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "person"},
		NotBefore:    execTestEnd.Add(-time.Hour),
		NotAfter:     execTestEnd,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	chain = append(sign(leaf, issuer, &leafKey.PublicKey, issuerKey),
		sign(issuer, issuer, &issuerKey.PublicKey, issuerKey)...)
	der, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	return chain, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

// requireNoKey fails when text holds a line of the key.
func requireNoKey(t *testing.T, text string, key []byte) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(string(key)), "\n") {
		if !strings.HasPrefix(line, "-----") && strings.Contains(text, line) {
			t.Fatal("the text holds a line of the private key")
		}
	}
}

// The answer has the fields of the upstream v1 form and no other, and the
// certificate chain and the key as they were given.
func TestExecCredential_MatchesTheUpstreamForm(t *testing.T) {
	chain, key := execTestPair(t)
	var out bytes.Buffer
	if err := WriteExecCredential(&out, chain, key); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("the answer is not one JSON document: %v", err)
	}
	want := map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1",
		"kind":       "ExecCredential",
		"status": map[string]any{
			"clientCertificateData": string(chain),
			"clientKeyData":         string(key),
			"expirationTimestamp":   "2031-03-06T01:30:20Z",
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Error("the answer is not the upstream form with the certificate, the key and the end given")
	}
}

// The end in the answer is the client certificate's own, not its issuer's.
func TestExecCredential_StatesItsEnd(t *testing.T) {
	chain, key := execTestPair(t)
	var out bytes.Buffer
	if err := WriteExecCredential(&out, chain, key); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Status struct {
			ExpirationTimestamp time.Time `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Status.ExpirationTimestamp.Equal(execTestEnd) {
		t.Errorf("expirationTimestamp = %v, want %v", got.Status.ExpirationTimestamp, execTestEnd)
	}
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// A certificate and a key that kubectl could not use together are refused with
// a typed error that does not hold the key, and nothing is written.
func TestExecCredential_RefusalHoldsNoKey(t *testing.T) {
	chain, key := execTestPair(t)
	_, otherKey := execTestPair(t)
	for name, tc := range map[string]struct{ chain, key []byte }{
		"no certificate":           {nil, key},
		"no key":                   {chain, nil},
		"key of another":           {chain, otherKey},
		"key cut short":            {chain, key[:len(key)/2]},
		"certificate is the key":   {key, key},
		"key without its PEM form": {chain, bytes.Split(key, []byte("\n"))[1]},
	} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			err := WriteExecCredential(&out, tc.chain, tc.key)
			var refused *ExecCredentialError
			if !errors.As(err, &refused) {
				t.Fatalf("error is %T, want *ExecCredentialError", err)
			}
			if out.Len() != 0 {
				t.Error("a refused answer was written")
			}
			for _, k := range [][]byte{key, otherKey} {
				requireNoKey(t, fmt.Sprintf("%v %+v", err, refused), k)
			}
		})
	}

	t.Run("output that fails", func(t *testing.T) {
		broken := errors.New("broken pipe")
		err := WriteExecCredential(failingWriter{broken}, chain, key)
		var refused *ExecCredentialError
		if !errors.As(err, &refused) || !errors.Is(err, broken) {
			t.Fatalf("error is %T, want *ExecCredentialError around the writer's", err)
		}
		requireNoKey(t, err.Error(), key)
	})
}

// The request kubectl sends is accepted, with and without the cluster.
func TestExecInfo_V1IsAccepted(t *testing.T) {
	for name, request := range map[string]string{
		"plain": `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","spec":{"interactive":false}}`,
		"with the cluster": `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential",` +
			`"spec":{"cluster":{"server":"https://192.0.2.10:6443","config":{"any":["thing"]}},"interactive":true}}`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(ExecInfoEnv, request)
			if err := CheckExecInfo(); err != nil {
				t.Error(err)
			}
		})
	}
}

// A request in another version is refused with an error that names it and holds
// nothing else of the request.
func TestExecInfo_AnotherVersionIsRefused(t *testing.T) {
	_, key := execTestPair(t)
	for _, version := range []string{
		"client.authentication.k8s.io/v1beta1",
		"client.authentication.k8s.io/v1alpha1",
		"client.authentication.k8s.io/v2",
		"v1",
		"",
	} {
		t.Run(version, func(t *testing.T) {
			request, err := json.Marshal(map[string]any{
				"apiVersion": version,
				"kind":       "ExecCredential",
				"status":     map[string]any{"clientKeyData": string(key)},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Setenv(ExecInfoEnv, string(request))
			err = CheckExecInfo()
			var refused *ExecInfoError
			if !errors.As(err, &refused) {
				t.Fatalf("error is %T, want *ExecInfoError", err)
			}
			if refused.Version != version {
				t.Errorf("Version = %q, want %q", refused.Version, version)
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("%q", version)) {
				t.Errorf("the error does not name version %q: %v", version, err)
			}
			requireNoKey(t, fmt.Sprintf("%v %+v", err, refused), key)
		})
	}
}

// A request that is not an ExecCredential document is refused.
func TestExecInfo_AnotherDocumentIsRefused(t *testing.T) {
	for name, request := range map[string]string{
		"another kind": `{"apiVersion":"client.authentication.k8s.io/v1","kind":"TokenReview"}`,
		"no kind":      `{"apiVersion":"client.authentication.k8s.io/v1"}`,
		"null":         `null`,
		"not JSON":     `apiVersion: client.authentication.k8s.io/v1`,
		"cut short":    `{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(ExecInfoEnv, request)
			var refused *ExecInfoError
			if err := CheckExecInfo(); !errors.As(err, &refused) {
				t.Errorf("error is %T, want *ExecInfoError", err)
			}
		})
	}
}

// Without the variable, or with an empty one, the plugin was not run by
// kubectl, and it answers in the one form it has.
func TestExecInfo_AbsentIsAccepted(t *testing.T) {
	t.Setenv(ExecInfoEnv, "")
	if err := CheckExecInfo(); err != nil {
		t.Errorf("empty: %v", err)
	}
	if err := os.Unsetenv(ExecInfoEnv); err != nil {
		t.Fatal(err)
	}
	if err := CheckExecInfo(); err != nil {
		t.Errorf("absent: %v", err)
	}
}
