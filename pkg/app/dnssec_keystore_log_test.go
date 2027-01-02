package app

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
)

// TestPublishDNSSECKeyStore_UnavailableIsLogged pins that a DNSSEC start with
// no QuicBaaS factory, or one whose SDK client is not up, writes its message;
// a nil error made the logger panic.
func TestPublishDNSSECKeyStore_UnavailableIsLogged(t *testing.T) {
	previous := dns.KeyStore
	dns.KeyStore = nil
	t.Cleanup(func() { dns.KeyStore = previous })

	notStarted, err := quicbaas.NewFactory(
		quicbaas.UnixSocketConfig(t.TempDir()+"/quicbaas.sock"), logging.DefaultLogger(), nil)
	require.NoError(t, err)

	for want, factory := range map[string]*quicbaas.Factory{
		"QuicBaaS factory unavailable":    nil,
		"QuicBaaS SDK client unavailable": notStarted,
	} {
		t.Run(want, func(t *testing.T) {
			var out bytes.Buffer
			app := &App{
				Logger:    logging.NewLogger(slog.LevelDebug, &out),
				DNSConfig: &dns.Config{DNSSEC: &dns.DNSSECConfig{Enabled: true}},
			}
			require.NotPanics(t, func() { app.publishDNSSECKeyStore(factory) })
			require.Contains(t, out.String(), want)
			require.Nil(t, dns.KeyStore)
		})
	}
}
