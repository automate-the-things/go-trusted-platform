package initrd

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/netip"
	"strings"
	"testing"
)

// Compile-time proof that the delivered configuration is the attach's third step.
var _ NBDDeviceConfigSource = (*DeliveredDeviceConfig)(nil)

type fakeDeviceConfigFetcher struct {
	raw    []byte
	err    error
	calls  int
	idevid *x509.Certificate
}

func (f *fakeDeviceConfigFetcher) FetchDeviceConfig(_ context.Context, idevid *x509.Certificate) ([]byte, error) {
	f.calls++
	f.idevid = idevid
	return f.raw, f.err
}

func testWGKey(b byte) string {
	k := make([]byte, 32)
	for i := range k {
		k[i] = b
	}
	return base64.StdEncoding.EncodeToString(k)
}

func deliveredConfigJSON(mutate func(string) string) []byte {
	doc := `{"hostname":"node-7","diskless_nbd":{` +
		`"overlay":{"interface":"wg-nbd","private_key":"` + testWGKey(1) + `",` +
		`"address":"198.51.100.7/32","peer_public_key":"` + testWGKey(2) + `",` +
		`"peer_endpoint":"192.0.2.1:51820","routes":["198.51.100.0/24"]},` +
		`"nbd_server":"198.51.100.1:10809","export":"node-7-root"}}`
	if mutate != nil {
		doc = mutate(doc)
	}
	return []byte(doc)
}

func enrolledIdentity() *ACMEIdentityEnroll {
	return &ACMEIdentityEnroll{IDevID: &x509.Certificate{Subject: pkix.Name{CommonName: "node-7"}, SerialNumber: big.NewInt(7)}}
}

// TestDeliveredDeviceConfig_KeysFromDeviceConfigOnly proves the overlay
// keys, address, peer and the NBD target all come from the configuration
// fetched with the enroll-01 IDevID, and nowhere else.
func TestDeliveredDeviceConfig_KeysFromDeviceConfigOnly(t *testing.T) {
	identity := enrolledIdentity()
	f := &fakeDeviceConfigFetcher{raw: deliveredConfigJSON(nil)}
	src := &DeliveredDeviceConfig{Fetcher: f, Identity: identity}
	cfg, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if f.calls != 1 || f.idevid != identity.IDevID {
		t.Fatalf("fetcher calls=%d idevid=%v, want 1 call with the enroll-01 IDevID", f.calls, f.idevid)
	}
	if cfg.Tunnel.Name != "wg-nbd" {
		t.Errorf("Name = %q", cfg.Tunnel.Name)
	}
	if got := base64.StdEncoding.EncodeToString(cfg.Tunnel.PrivateKey); got != testWGKey(1) {
		t.Errorf("PrivateKey = %s", got)
	}
	if got := base64.StdEncoding.EncodeToString(cfg.Tunnel.PeerPublicKey); got != testWGKey(2) {
		t.Errorf("PeerPublicKey = %s", got)
	}
	if cfg.Tunnel.Address != netip.MustParsePrefix("198.51.100.7/32") {
		t.Errorf("Address = %s", cfg.Tunnel.Address)
	}
	if cfg.Tunnel.PeerEndpoint != netip.MustParseAddrPort("192.0.2.1:51820") {
		t.Errorf("PeerEndpoint = %s", cfg.Tunnel.PeerEndpoint)
	}
	if len(cfg.Tunnel.Routes) != 1 || cfg.Tunnel.Routes[0] != netip.MustParsePrefix("198.51.100.0/24") {
		t.Errorf("Routes = %v", cfg.Tunnel.Routes)
	}
	if cfg.NBDServer != netip.MustParseAddrPort("198.51.100.1:10809") || cfg.Export != "node-7-root" {
		t.Errorf("NBD = %s %q", cfg.NBDServer, cfg.Export)
	}
}

// TestDeliveredDeviceConfig_DefaultInterfaceName proves an omitted
// interface name falls back to the attach's default.
func TestDeliveredDeviceConfig_DefaultInterfaceName(t *testing.T) {
	raw := deliveredConfigJSON(func(s string) string {
		return strings.Replace(s, `"interface":"wg-nbd",`, "", 1)
	})
	src := &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
	cfg, err := src.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if cfg.Tunnel.Name != DefaultNBDOverlayInterface {
		t.Errorf("Name = %q, want %q", cfg.Tunnel.Name, DefaultNBDOverlayInterface)
	}
}

// TestDeliveredDeviceConfig_Refuses proves the step never hands the overlay
// a partial or unauthenticated configuration.
func TestDeliveredDeviceConfig_Refuses(t *testing.T) {
	replace := func(old, new string) func(string) string {
		return func(s string) string { return strings.Replace(s, old, new, 1) }
	}
	cases := []struct {
		name     string
		src      func() *DeliveredDeviceConfig
		wantText string
	}{
		{"no fetcher", func() *DeliveredDeviceConfig {
			return &DeliveredDeviceConfig{Identity: enrolledIdentity()}
		}, "no device configuration client"},
		{"no identity", func() *DeliveredDeviceConfig {
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: deliveredConfigJSON(nil)}}
		}, "no IDevID"},
		{"not enrolled", func() *DeliveredDeviceConfig {
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: deliveredConfigJSON(nil)}, Identity: &ACMEIdentityEnroll{}}
		}, "no IDevID"},
		{"fetch fails", func() *DeliveredDeviceConfig {
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{err: errors.New("tls: bad certificate")}, Identity: enrolledIdentity()}
		}, "tls: bad certificate"},
		{"not JSON", func() *DeliveredDeviceConfig {
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: []byte("{")}, Identity: enrolledIdentity()}
		}, "decode"},
		{"no diskless_nbd section", func() *DeliveredDeviceConfig {
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: []byte(`{"hostname":"node-7"}`)}, Identity: enrolledIdentity()}
		}, "diskless_nbd"},
		{"short private key", func() *DeliveredDeviceConfig {
			raw := deliveredConfigJSON(replace(testWGKey(1), base64.StdEncoding.EncodeToString([]byte("short"))))
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
		}, "private_key"},
		{"bad peer key", func() *DeliveredDeviceConfig {
			raw := deliveredConfigJSON(replace(testWGKey(2), "!!"))
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
		}, "peer_public_key"},
		{"bad address", func() *DeliveredDeviceConfig {
			raw := deliveredConfigJSON(replace(`"198.51.100.7/32"`, `"198.51.100.7"`))
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
		}, "address"},
		{"bad endpoint", func() *DeliveredDeviceConfig {
			raw := deliveredConfigJSON(replace(`"192.0.2.1:51820"`, `"gw.example"`))
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
		}, "peer_endpoint"},
		{"bad route", func() *DeliveredDeviceConfig {
			raw := deliveredConfigJSON(replace(`"198.51.100.0/24"`, `"nope"`))
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
		}, "routes"},
		{"bad interface", func() *DeliveredDeviceConfig {
			raw := deliveredConfigJSON(replace(`"wg-nbd"`, `"wg/../eth0"`))
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
		}, "interface"},
		{"bad nbd server", func() *DeliveredDeviceConfig {
			raw := deliveredConfigJSON(replace(`"198.51.100.1:10809"`, `"198.51.100.1"`))
			return &DeliveredDeviceConfig{Fetcher: &fakeDeviceConfigFetcher{raw: raw}, Identity: enrolledIdentity()}
		}, "nbd_server"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := tc.src().Fetch(context.Background())
			if err == nil {
				t.Fatalf("Fetch returned %+v, want an error", cfg)
			}
			if cfg != nil {
				t.Errorf("Fetch returned a configuration with its error")
			}
			if !strings.Contains(err.Error(), tc.wantText) {
				t.Errorf("error %q does not name %q", err, tc.wantText)
			}
		})
	}
}
