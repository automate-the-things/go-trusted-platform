package commands

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/api/daemon"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
)

// edgeOnlyRegistry has what a web service with only virtual hosts asks for.
type edgeOnlyRegistry struct{ v1.RestHandlerRegistry }

func (edgeOnlyRegistry) JSONWebTokenHandler() jwt.TokenHandler       { return nil }
func (edgeOnlyRegistry) ACMERestService() trustedca.ACMERestServicer { return nil }

// unusedCA is never called: the web services under test have no TLS port.
type unusedCA struct {
	trustedca.CACertificateAuthority
}

func newPlainWebServer(t *testing.T, name string, port int) *webservice.WebServerV1 {
	t.Helper()
	ws, err := webservice.NewWebServerV1(context.Background(), false, logging.DefaultLogger(), unusedCA{}, nil,
		&v1.Config{
			Name: name, BindHost: "127.0.0.1", Port: port, Surface: v1.SurfaceEdge,
			VirtualHosts: &[]v1.VirtualHost{{Hosts: []string{"app.example.com"}, Home: t.TempDir()}},
		}, edgeOnlyRegistry{}, &xkmssdk.KeyAttributes{})
	require.NoError(t, err)
	return ws
}

// plainClient opens a new connection for every request.
var plainClient = &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}

// freePort returns a loopback TCP port nothing listens on.
func freePort(t *testing.T) int {
	t.Helper()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, free.Close())
	return free.Addr().(*net.TCPAddr).Port
}

// waitServing returns once the web service at url answers.
func waitServing(t *testing.T, url string) {
	t.Helper()
	require.Eventually(t, func() bool {
		resp, err := plainClient.Get(url)
		if err != nil {
			return false
		}
		return resp.Body.Close() == nil
	}, 10*time.Second, 10*time.Millisecond, "the first web service serves")
}

// TestServeStop_OccupiedListenerStopsTheOthers pins that a web service whose
// port is in use ends the serve loop with an error, and that the stop then
// closes the web service that was already serving and the daemon.
func TestServeStop_OccupiedListenerStopsTheOthers(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = occupied.Close() }()
	servingPort := freePort(t)

	daemonStopped := false
	stop := newServeStop(logging.DefaultLogger(), func(context.Context) error {
		daemonStopped = true
		return nil
	}, 2)

	firstEnded := make(chan struct{})
	stop.runWebServer("first", newPlainWebServer(t, "first", servingPort), func() { close(firstEnded) })
	defer stop.run(context.Background())
	url := "http://127.0.0.1:" + strconv.Itoa(servingPort) + "/"
	waitServing(t, url)

	secondEnded := make(chan struct{})
	stop.runWebServer("second",
		newPlainWebServer(t, "second", occupied.Addr().(*net.TCPAddr).Port), func() { close(secondEnded) })

	err = stop.wait(make(chan os.Signal))
	require.ErrorIs(t, err, syscall.EADDRINUSE)
	var startup ErrServeStartup
	require.ErrorAs(t, err, &startup)
	assert.Equal(t, "webservice second", startup.Phase)
	<-secondEnded

	stop.run(context.Background())
	<-firstEnded
	assert.True(t, daemonStopped)
	_, err = plainClient.Get(url)
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
}

// failingSigner is a key store that has no signer.
type failingSigner struct {
	v1.XKMSSigner
	err error
}

func (s failingSigner) Signer(context.Context, *xkmssdk.KeyAttributes) (crypto.Signer, error) {
	return nil, s.err
}

// TestNewWebServer_SignerErrorStopsTheOthers pins that a web service without a
// signer is an error of the start, so the deferred stop closes the web service
// that already serves and the daemon.
func TestNewWebServer_SignerErrorStopsTheOthers(t *testing.T) {
	keyAttrs, err := xkmssdk.KeyAttributesFromConfig(&xkmssdk.KeyConfig{
		CN: "second", Hash: "SHA256", StoreType: xkmssdk.StoreSoftware,
		KeyAlgorithm:       xkmssdk.KeyAlgorithmString(x509.RSA.String()),
		SignatureAlgorithm: xkmssdk.SignatureAlgorithmName(x509.SHA256WithRSA.String()),
	})
	require.NoError(t, err)
	noSigner := errors.New("the TPM does not answer")
	port := freePort(t)
	url := "http://127.0.0.1:" + strconv.Itoa(port) + "/"

	daemonStopped := false
	firstEnded := make(chan struct{})
	start := func() error {
		stop := newServeStop(logging.DefaultLogger(), func(context.Context) error {
			daemonStopped = true
			return nil
		}, 2)
		defer stop.run(context.Background())
		stop.runWebServer("first", newPlainWebServer(t, "first", port), func() { close(firstEnded) })
		waitServing(t, url)

		_, err := newWebServer(context.Background(), v1.RegistryParams{
			CA: unusedCA{}, Logger: logging.DefaultLogger(), ServerKeyAttributes: keyAttrs,
			WebServiceConfig: &v1.Config{Name: "second"}, XKMS: failingSigner{err: noSigner},
		}, func(daemon.PlatformJWTVerifier) { t.Error("no verifier without a signer") })
		return err
	}

	require.ErrorIs(t, start(), noSigner)
	<-firstEnded
	assert.True(t, daemonStopped)
	_, err = plainClient.Get(url)
	require.ErrorIs(t, err, syscall.ECONNREFUSED)
}

// TestServeStop_SignalIsNotAnError pins that a stop signal ends wait without
// an error.
func TestServeStop_SignalIsNotAnError(t *testing.T) {
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	stop := newServeStop(logging.DefaultLogger(), func(context.Context) error { return nil }, 1)
	require.NoError(t, stop.wait(signals))
}
