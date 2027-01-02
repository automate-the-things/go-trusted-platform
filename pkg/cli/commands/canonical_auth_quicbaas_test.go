package commands

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestResolveQuicBaaSAddress(t *testing.T) {
	withContext := func(c *cli.Context) *cli.CommonFlags {
		return &cli.CommonFlags{GetContext: func() (*cli.Context, error) { return c, nil }}
	}
	cases := []struct {
		name     string
		env      string
		flags    *cli.CommonFlags
		wantAddr string
		wantOpts int
		wantErr  string
	}{
		{name: "env socket", env: "/tmp/q.sock", wantAddr: "/tmp/q.sock", wantOpts: 1},
		{name: "env https selects REST", env: " https://q.example:8443 ", wantAddr: "https://q.example:8443", wantOpts: 1},
		{name: "env host:port defaults to gRPC", env: "q.example:9000", wantAddr: "q.example:9000", wantOpts: 0},
		{name: "no flags uses the local socket", wantAddr: "/run/quicbaas.sock", wantOpts: 1},
		{name: "local context", flags: withContext(&cli.Context{Type: cli.ContextTypeLocal}), wantAddr: "/run/quicbaas.sock", wantOpts: 1},
		{
			name:     "remote context",
			flags:    withContext(&cli.Context{Type: cli.ContextTypeRemote, Remote: &cli.RemoteContext{Server: "http://q:80"}}),
			wantAddr: "http://q:80", wantOpts: 1,
		},
		{name: "remote without a server", flags: withContext(&cli.Context{Name: "prod", Type: cli.ContextTypeRemote}), wantErr: `remote context "prod" has no server`},
		{name: "embedded context", flags: withContext(&cli.Context{Type: cli.ContextTypeEmbedded}), wantErr: "embedded context cannot dial quicbaas"},
		{name: "unknown context type", flags: withContext(&cli.Context{Type: "carrier-pigeon"}), wantErr: `unsupported context type "carrier-pigeon"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PLATFORMCTL_QUICBAAS_ADDR", tc.env)

			addr, opts, err := resolveQuicBaaSAddress(tc.flags)

			if tc.wantErr != "" {
				var msgErr *MessageError
				require.ErrorAs(t, err, &msgErr)
				assert.Contains(t, msgErr.Msg, tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.wantAddr, addr)
			assert.Len(t, opts, tc.wantOpts)
		})
	}
}

func TestResolveQuicBaaSAddress_ReturnsTheContextFailure(t *testing.T) {
	t.Setenv("PLATFORMCTL_QUICBAAS_ADDR", "")
	cause := errors.New("no config")
	flags := &cli.CommonFlags{GetContext: func() (*cli.Context, error) { return nil, cause }}

	_, _, err := resolveQuicBaaSAddress(flags)

	require.ErrorIs(t, err, cause)
}

func TestDefaultAuthClientFactory_RefusesAnEmbeddedContext(t *testing.T) {
	t.Setenv("PLATFORMCTL_QUICBAAS_ADDR", "")
	flags := &cli.CommonFlags{GetContext: func() (*cli.Context, error) {
		return &cli.Context{Type: cli.ContextTypeEmbedded}, nil
	}}

	svc, err := defaultAuthClientFactory(context.Background(), flags)

	var msgErr *MessageError
	require.ErrorAs(t, err, &msgErr)
	assert.Nil(t, svc)
}
