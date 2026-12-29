package commands

import (
	"context"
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

// TestServeStop_OccupiedListenerStopsTheOthers pins that a web service whose
// port is in use ends the serve loop with an error, and that the stop then
// closes the web service that was already serving and the daemon.
func TestServeStop_OccupiedListenerStopsTheOthers(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = occupied.Close() }()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	servingPort := free.Addr().(*net.TCPAddr).Port
	require.NoError(t, free.Close())

	daemonStopped := false
	stop := newServeStop(logging.DefaultLogger(), func(context.Context) error {
		daemonStopped = true
		return nil
	}, 2)

	firstEnded := make(chan struct{})
	stop.runWebServer("first", newPlainWebServer(t, "first", servingPort), func() { close(firstEnded) })
	defer stop.run(context.Background())
	url := "http://127.0.0.1:" + strconv.Itoa(servingPort) + "/"
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	require.Eventually(t, func() bool {
		resp, err := client.Get(url)
		if err != nil {
			return false
		}
		return resp.Body.Close() == nil
	}, 10*time.Second, 10*time.Millisecond, "the first web service serves")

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
	_, err = client.Get(url)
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
