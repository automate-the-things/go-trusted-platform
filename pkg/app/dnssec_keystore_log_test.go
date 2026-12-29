package app

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// TestPublishDNSSECKeyStore_NoFactoryIsLogged pins that a DNSSEC start with no
// QuicBaaS factory writes its message; a nil error made the logger panic.
func TestPublishDNSSECKeyStore_NoFactoryIsLogged(t *testing.T) {
	previous := dns.KeyStore
	dns.KeyStore = nil
	t.Cleanup(func() { dns.KeyStore = previous })

	var out bytes.Buffer
	app := &App{
		Logger:    logging.NewLogger(slog.LevelDebug, &out),
		DNSConfig: &dns.Config{DNSSEC: &dns.DNSSECConfig{Enabled: true}},
	}
	require.NotPanics(t, func() { app.publishDNSSECKeyStore(nil) })
	require.Contains(t, out.String(), "QuicBaaS factory unavailable")
}
