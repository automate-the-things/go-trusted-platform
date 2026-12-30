package commands

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	"github.com/spf13/cobra"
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

// lockedBuffer is a buffer the command writes while the test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestServeWebservices_SaysRunningOnceBound pins that the message a container's
// first start waits for comes only once every web service has its listeners.
func TestServeWebservices_SaysRunningOnceBound(t *testing.T) {
	const running = "Platform daemon running with webservices."
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, occupied.Close()) }()

	// start serves web services on ports; a value on the returned channel is
	// what serveWebservices returned.
	start := func(t *testing.T, notServed []string, ports ...int) (*lockedBuffer, chan os.Signal, chan error) {
		stop := newServeStop(logging.DefaultLogger(), func(context.Context) error { return nil }, len(ports))
		t.Cleanup(func() { stop.run(context.Background()) })
		for _, port := range ports {
			name := strconv.Itoa(port)
			stop.runWebServer(name, newPlainWebServer(t, name, port), func() {})
		}
		out := &lockedBuffer{}
		cmd := &cobra.Command{}
		cmd.SetOut(out)
		cmd.SetErr(out)
		signals, ended := make(chan os.Signal, 1), make(chan error, 1)
		go func() { ended <- serveWebservices(cmd, logging.DefaultLogger(), stop, signals, notServed) }()
		return out, signals, ended
	}

	t.Run("every address free", func(t *testing.T) {
		first, second := freePort(t), freePort(t)
		out, signals, ended := start(t, nil, first, second)
		require.Eventually(t, func() bool { return strings.Contains(out.String(), running) },
			10*time.Second, time.Millisecond)
		for _, port := range []int{first, second} {
			conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			require.NoError(t, err, "bound when the message is out")
			require.NoError(t, conn.Close())
		}
		signals <- syscall.SIGTERM
		require.NoError(t, <-ended)
	})
	t.Run("one address in use", func(t *testing.T) {
		out, _, ended := start(t, nil, freePort(t), occupied.Addr().(*net.TCPAddr).Port)
		require.ErrorIs(t, <-ended, syscall.EADDRINUSE)
		assert.NotContains(t, out.String(), running)
		assert.Contains(t, out.String(), "address already in use")
	})
	t.Run("one web service without a listener", func(t *testing.T) {
		port := freePort(t)
		out, signals, ended := start(t, []string{"keyless"}, port)
		waitServing(t, "http://127.0.0.1:"+strconv.Itoa(port)+"/")
		signals <- syscall.SIGTERM
		require.NoError(t, <-ended)
		assert.NotContains(t, out.String(), running)
	})
}

// TestServeStop_SignalIsNotAnError pins that a stop signal ends wait without
// an error.
func TestServeStop_SignalIsNotAnError(t *testing.T) {
	signals := make(chan os.Signal, 1)
	signals <- syscall.SIGTERM
	stop := newServeStop(logging.DefaultLogger(), func(context.Context) error { return nil }, 1)
	require.NoError(t, stop.wait(signals))
}
