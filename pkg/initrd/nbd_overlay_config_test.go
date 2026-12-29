package initrd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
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

// testCRL is a DER revocation list of a tunnel certificate issuer.
func testCRL(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	issuer := &x509.Certificate{
		Subject:      pkix.Name{CommonName: "tunnel CA"},
		KeyUsage:     x509.KeyUsageCRLSign,
		SubjectKeyId: []byte{1, 2, 3, 4},
	}
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: now, NextUpdate: now.Add(time.Hour),
	}, issuer, key)
	if err != nil {
		t.Fatalf("CreateRevocationList: %v", err)
	}
	return der
}

// deliveredIPsecJSON is a delivered configuration of the IPsec form, with old
// replaced by repl once.
func deliveredIPsecJSON(crl []byte, old, repl string) []byte {
	doc := `{"hostname":"node-7","diskless_nbd":{` +
		`"ipsec":{"peer":"192.0.2.1","crls":["` + base64.StdEncoding.EncodeToString(crl) + `"]},` +
		`"nbd_server":"192.0.2.1:10809","export":"node-7-root"}}`
	return []byte(strings.Replace(doc, old, repl, 1))
}

// refusedOverlayConfig requires raw to be refused with an error naming text.
func refusedOverlayConfig(t *testing.T, raw []byte, text string) {
	t.Helper()
	cfg, err := ParseNBDOverlayDeviceConfig(raw)
	if err == nil {
		t.Fatalf("parsed %+v, want an error", cfg)
	}
	if cfg != nil {
		t.Errorf("returned a configuration with its error")
	}
	if !strings.Contains(err.Error(), text) {
		t.Errorf("error %q does not name %q", err, text)
	}
}

// TestNBDOverlayConfig_IPsecCarriesNoKey proves the IPsec form holds the peer
// and the CRLs only: a key in it refuses the whole configuration, and so do a
// peer or CRLs that are missing or malformed, when the object is read.
func TestNBDOverlayConfig_IPsecCarriesNoKey(t *testing.T) {
	crl := testCRL(t)
	cfg, err := ParseNBDOverlayDeviceConfig(deliveredIPsecJSON(crl, "", ""))
	if err != nil {
		t.Fatalf("ParseNBDOverlayDeviceConfig: %v", err)
	}
	want := NBDOverlayTunnelConfig{IPsec: &NBDOverlayIPsecConfig{
		Peer: netip.MustParseAddr("192.0.2.1"), Port: 10809, CRLs: [][]byte{crl},
	}}
	if !reflect.DeepEqual(cfg.Tunnel, want) {
		t.Errorf("Tunnel = %+v, want %+v", cfg.Tunnel, want)
	}
	if cfg.NBDServer != netip.MustParseAddrPort("192.0.2.1:10809") || cfg.Export != "node-7-root" {
		t.Errorf("NBD = %s %q", cfg.NBDServer, cfg.Export)
	}

	peer, crls := `"peer":"192.0.2.1"`, `"`+base64.StdEncoding.EncodeToString(crl)+`"`
	for name, tc := range map[string]struct{ old, repl, text string }{
		"private key":    {peer, peer + `,"private_key":"` + testWGKey(1) + `"`, "private_key"},
		"pre-shared key": {peer, peer + `,"psk":"c2VjcmV0"`, "psk"},
		"no peer":        {peer + ",", "", "ipsec peer"},
		"peer a name":    {peer, `"peer":"nbd.example"`, "ipsec peer"},
		"peer a prefix":  {peer, `"peer":"192.0.2.0/24"`, "ipsec peer"},
		"peer unset":     {peer, `"peer":"0.0.0.0"`, "ipsec peer"},
		"peer multicast": {peer, `"peer":"224.0.0.1"`, "ipsec peer"},
		"peer with zone": {peer, `"peer":"2001:db8::1%eth0"`, "ipsec peer"},
		"no crls":        {crls, "", "ipsec crls"},
		"crl not base64": {crls, `"!!"`, "ipsec"},
		"crl not DER":    {crls, crls + `,"Y3Js"`, "ipsec crls[1]"},
	} {
		t.Run(name, func(t *testing.T) {
			refusedOverlayConfig(t, deliveredIPsecJSON(crl, tc.old, tc.repl), tc.text)
		})
	}
}

// TestNBDOverlayConfig_IPsecServerIsThePeer proves the NBD server must be the
// host the security association runs to: both when the object is read and when
// the attach takes a configuration, before the tunnel comes up.
func TestNBDOverlayConfig_IPsecServerIsThePeer(t *testing.T) {
	crl := testCRL(t)
	for name, server := range map[string]string{
		"another host": "192.0.2.9:10809",
		"no port":      "192.0.2.1",
		"port zero":    "192.0.2.1:0",
	} {
		t.Run(name, func(t *testing.T) {
			refusedOverlayConfig(t, deliveredIPsecJSON(crl, "192.0.2.1:10809", server), "nbd_server")
		})
	}

	withNBDOverlayKind(t, NBDOverlayIPsec)
	for name, tc := range map[string]struct {
		server string
		ok     bool
	}{
		"attach to the peer":     {"192.0.2.1:10809", true},
		"attach to another host": {"192.0.2.9:10809", false},
		"attach to another port": {"192.0.2.1:10810", false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := ParseNBDOverlayDeviceConfig(deliveredIPsecJSON(crl, "", ""))
			if err != nil {
				t.Fatalf("ParseNBDOverlayDeviceConfig: %v", err)
			}
			cfg.NBDServer = netip.MustParseAddrPort(tc.server)
			r, steps := newOverlayRecorder("")
			iface := "eth0"
			r.cfg, r.upIface = cfg, &iface
			_, err = AttachNBDOverlay(context.Background(), steps)
			if tc.ok {
				if err != nil || r.gotIface != iface || r.gotServer != cfg.NBDServer || r.gotTunnel.IPsec != cfg.Tunnel.IPsec {
					t.Errorf("attach: %v, bound to %q for %s with %+v", err, r.gotIface, r.gotServer, r.gotTunnel)
				}
				return
			}
			requireConfigStepRefusal(t, r, err)
		})
	}
}

// requireConfigStepRefusal requires the attach to have stopped at the device
// configuration, with neither a tunnel nor an NBD session.
func requireConfigStepRefusal(t *testing.T, r *overlayRecorder, err error) {
	t.Helper()
	var stepErr *NBDOverlayStepError
	if !errors.As(err, &stepErr) || stepErr.Step != NBDOverlayStepConfig {
		t.Errorf("error = %v, want a %s step error", err, NBDOverlayStepConfig)
	}
	if !slices.Equal(r.calls, nbdOverlayOrder[:3]) {
		t.Errorf("ran %v, want %v", r.calls, nbdOverlayOrder[:3])
	}
}

// TestNBDOverlayConfig_KindOfTheBuildOnly proves the delivered object holds
// exactly one kind of tunnel, and that a build refuses the kind it does not
// have with a typed error before the tunnel step, keeping no key.
func TestNBDOverlayConfig_KindOfTheBuildOnly(t *testing.T) {
	crl := testCRL(t)
	wireGuard := deliveredConfigJSON(nil)
	ipsec := deliveredIPsecJSON(crl, "", "")

	t.Run("both", func(t *testing.T) {
		raw := deliveredConfigJSON(func(s string) string {
			return strings.Replace(s, `"overlay":`, `"ipsec":{"peer":"192.0.2.1","crls":["`+
				base64.StdEncoding.EncodeToString(crl)+`"]},"overlay":`, 1)
		})
		refusedOverlayConfig(t, raw, "both overlay and ipsec")
	})
	t.Run("none", func(t *testing.T) {
		refusedOverlayConfig(t, []byte(`{"diskless_nbd":{"nbd_server":"192.0.2.1:10809","export":"node-7-root"}}`),
			"neither overlay nor ipsec")
	})

	for _, tc := range []struct {
		build, other NBDOverlayKind
		has, refused []byte
	}{
		{NBDOverlayWireGuard, NBDOverlayIPsec, wireGuard, ipsec},
		{NBDOverlayIPsec, NBDOverlayWireGuard, ipsec, wireGuard},
	} {
		t.Run("build with "+string(tc.build), func(t *testing.T) {
			withNBDOverlayKind(t, tc.build)
			attach := func(raw []byte, mutate func(*NBDOverlayTunnelConfig)) (*overlayRecorder, error) {
				cfg, err := ParseNBDOverlayDeviceConfig(raw)
				if err != nil {
					t.Fatalf("ParseNBDOverlayDeviceConfig: %v", err)
				}
				if mutate != nil {
					mutate(&cfg.Tunnel)
				}
				r, steps := newOverlayRecorder("")
				iface := "eth0"
				r.cfg, r.upIface = cfg, &iface
				_, err = AttachNBDOverlay(context.Background(), steps)
				return r, err
			}

			if _, err := attach(tc.has, nil); err != nil {
				t.Errorf("the build's own kind: %v", err)
			}

			r, err := attach(tc.refused, nil)
			requireConfigStepRefusal(t, r, err)
			var kindErr *NBDOverlayKindError
			if !errors.As(err, &kindErr) || kindErr.Kind != tc.other || kindErr.Want != tc.build {
				t.Errorf("error = %v, want an NBDOverlayKindError for %s", err, tc.other)
			}
			if key := r.cfg.Tunnel.PrivateKey; !bytes.Equal(key, make([]byte, len(key))) {
				t.Errorf("private key left after the refusal")
			}

			// A source other than the delivered document can hand over both
			// kinds or none.
			r, err = attach(tc.has, func(c *NBDOverlayTunnelConfig) {
				c.Name = "wg-nbd"
				if c.IPsec == nil {
					c.IPsec = &NBDOverlayIPsecConfig{}
				}
			})
			requireConfigStepRefusal(t, r, err)
			r, err = attach(tc.has, func(c *NBDOverlayTunnelConfig) { *c = NBDOverlayTunnelConfig{} })
			requireConfigStepRefusal(t, r, err)
		})
	}
}
