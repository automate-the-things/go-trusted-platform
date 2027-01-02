package app

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

func TestCoverage964b_NewDNSService(t *testing.T) {
	var msgErr *MessageError
	_, err := (&App{Logger: logging.DefaultLogger(), DNSConfig: &dns.Config{}}).newDNSService()
	require.ErrorAs(t, err, &msgErr, "DNS requires the QuicBaaS factory")

	a := newStoresHarness(t)
	a.DNSConfig.DNSSEC = &dns.DNSSECConfig{Enabled: true}
	svc, err := a.newDNSService()
	require.NoError(t, err)
	require.NotNil(t, svc)
}
