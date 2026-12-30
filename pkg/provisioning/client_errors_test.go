package provisioning

import (
	"context"
	"net"
	"net/http"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newClientForURL builds an mTLS client against serverURL with a fresh device
// certificate and the given CA pool's server.
func newClientForURL(t *testing.T, serverURL string) *Client {
	t.Helper()

	_, caPool := startTLSTestServer(t, http.NotFoundHandler())
	cert, key := generateTestCertificate(t, "test-device")
	client, err := NewClient(&ClientConfig{
		ServerURL:   serverURL,
		Certificate: cert,
		PrivateKey:  key,
		CACertPool:  caPool,
	}, logging.DefaultLogger())
	require.NoError(t, err)
	return client
}

// refusingServerURL returns the URL of a listener that accepts each connection
// and closes it at once, so every request fails in the transport.
func refusingServerURL(t *testing.T) string {
	t.Helper()

	// Keep the port owned by this test for its whole life: a freed port can
	// be taken over by another test server in the same job, which would
	// answer the request instead of the transport failing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	return "https://" + ln.Addr().String()
}

func TestClient_RequestErrors(t *testing.T) {
	tests := []struct {
		name      string
		serverURL func(t *testing.T) string
		call      func(c *Client) (any, error)
		want      error
	}{
		{
			name:      "activate with an unparseable URL",
			serverURL: func(*testing.T) string { return "https://bad\x7fhost" },
			call:      func(c *Client) (any, error) { return c.Activate(context.Background()) },
			want:      ErrActivationFailed,
		},
		{
			name:      "heartbeat with an unparseable URL",
			serverURL: func(*testing.T) string { return "https://bad\x7fhost" },
			call:      func(c *Client) (any, error) { return c.Heartbeat(context.Background()) },
			want:      ErrHeartbeatFailed,
		},
		{
			name:      "activate against a closed server",
			serverURL: refusingServerURL,
			call:      func(c *Client) (any, error) { return c.Activate(context.Background()) },
			want:      ErrConnectionFailed,
		},
		{
			name:      "heartbeat against a closed server",
			serverURL: refusingServerURL,
			call:      func(c *Client) (any, error) { return c.Heartbeat(context.Background()) },
			want:      ErrConnectionFailed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := newClientForURL(t, tt.serverURL(t))

			resp, err := tt.call(client)

			require.ErrorIs(t, err, tt.want)
			var sentinelErr *SentinelCauseError
			require.ErrorAs(t, err, &sentinelErr)
			assert.Equal(t, tt.want, sentinelErr.Sentinel)
			assert.Nil(t, resp)
		})
	}
}
