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

package commands

import (
	"crypto/x509"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
)

// enrollmentCA is a CA that accepts one CSR and answers it with a fixed
// credential.
type enrollmentCA struct {
	csr, secret []byte
}

func (c enrollmentCA) VerifyTCG_CSR_IDevIDBytes(packedCSR []byte, _ x509.SignatureAlgorithm) ([]byte, []byte, []byte, error) {
	if string(packedCSR) != string(c.csr) {
		return nil, nil, nil, x509.ErrUnsupportedAlgorithm
	}
	return []byte("blob"), []byte("encrypted"), c.secret, nil
}

func (enrollmentCA) DefaultSignatureAlgorithm() x509.SignatureAlgorithm { return x509.SHA256WithRSA }

// deviceOnReservedAddress serves handler on the loopback address, one of the
// reserved addresses the challenge client refuses unless private targets are
// allowed.
func deviceOnReservedAddress(t *testing.T, handler http.HandlerFunc) (host, port string) {
	t.Helper()
	device := httptest.NewServer(handler)
	t.Cleanup(device.Close)
	host, port, err := net.SplitHostPort(device.Listener.Addr().String())
	require.NoError(t, err)
	return host, port
}

func TestBuildChallengeMap_HTTP01ValidatesAPrivateTarget(t *testing.T) {
	host, port := deviceOnReservedAddress(t, func(w http.ResponseWriter, _ *http.Request) {
		_, err := io.WriteString(w, "token.thumbprint")
		assert.NoError(t, err)
	})
	challenges, err := buildChallengeMap([]string{"http-01"}, nil, v1.ACMEDeviceAttestConfig{})
	require.NoError(t, err)

	verify := challenges["http-01"]
	require.NoError(t, verify(net.DefaultResolver, nil, host, port, "token", "token.thumbprint"))
	require.Error(t, verify(net.DefaultResolver, nil, host, port, "token", "token.other"))
}

func TestBuildChallengeMap_Enroll01ValidatesAPrivateTarget(t *testing.T) {
	ca := enrollmentCA{csr: []byte("csr"), secret: []byte("secret")}
	activated := ca.secret
	host, port := deviceOnReservedAddress(t, func(w http.ResponseWriter, r *http.Request) {
		body := activated
		if r.Method == http.MethodGet {
			body = []byte(base64.RawURLEncoding.EncodeToString(ca.csr))
		}
		_, err := w.Write(body)
		assert.NoError(t, err)
	})
	challenges, err := buildChallengeMap([]string{"enroll-01"}, ca, v1.ACMEDeviceAttestConfig{})
	require.NoError(t, err)

	verify := challenges["enroll-01"]
	require.NoError(t, verify(net.DefaultResolver, nil, host, port, "token", "token.thumbprint"))
	activated = []byte("another secret")
	require.Error(t, verify(net.DefaultResolver, nil, host, port, "token", "token.thumbprint"))
}
