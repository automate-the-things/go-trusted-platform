package initrd

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/netip"
)

// DefaultNBDOverlayInterface is the overlay interface name used when the
// device configuration names none.
const DefaultNBDOverlayInterface = "wg-nbd"

// wireGuardKeyLen is the length of a Curve25519 WireGuard key.
const wireGuardKeyLen = 32

// DeviceConfigFetcher fetches the node's signed device configuration (the
// configdelivery document, JSON) over mTLS with the IDevID enroll-01 issued.
type DeviceConfigFetcher interface {
	FetchDeviceConfig(ctx context.Context, idevid *x509.Certificate) ([]byte, error)
}

// DeliveredDeviceConfig is the diskless-nbd attach's device configuration
// step (NBDDeviceConfigSource). It runs after enroll-01 and fetches with the
// IDevID that step kept, so the tunnel's settings come only from the
// configuration delivered to the enrolled node.
//
// The overlay part of the document is its "diskless_nbd" object. It holds one
// tunnel, "overlay" (WireGuard) or "ipsec":
//
//	{"diskless_nbd": {
//	  "overlay": {"interface": "wg-nbd", "private_key": "<base64>",
//	    "address": "198.51.100.7/32", "peer_public_key": "<base64>",
//	    "peer_endpoint": "192.0.2.1:51820", "routes": ["198.51.100.0/24"]},
//	  "nbd_server": "198.51.100.1:10809", "export": "node-7-root"}}
//
//	{"diskless_nbd": {
//	  "ipsec": {"peer": "192.0.2.1", "crls": ["<base64 DER>"]},
//	  "nbd_server": "192.0.2.1:10809", "export": "node-7-root"}}
type DeliveredDeviceConfig struct {
	Fetcher  DeviceConfigFetcher
	Identity *ACMEIdentityEnroll
}

type deliveredNBDOverlay struct {
	DisklessNBD *struct {
		Overlay   *deliveredWireGuard `json:"overlay"`
		IPsec     *deliveredIPsec     `json:"ipsec"`
		NBDServer string              `json:"nbd_server"`
		Export    string              `json:"export"`
	} `json:"diskless_nbd"`
}

type deliveredWireGuard struct {
	Interface     string   `json:"interface"`
	PrivateKey    string   `json:"private_key"`
	Address       string   `json:"address"`
	PeerPublicKey string   `json:"peer_public_key"`
	PeerEndpoint  string   `json:"peer_endpoint"`
	Routes        []string `json:"routes"`
}

type deliveredIPsec struct {
	Peer string   `json:"peer"`
	CRLs [][]byte `json:"crls"`
}

// UnmarshalJSON refuses every member but the two the form has. The IPsec form
// carries no key, so a document that puts one there is wrong and is not used.
func (d *deliveredIPsec) UnmarshalJSON(raw []byte) error {
	type plain deliveredIPsec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode((*plain)(d)); err != nil {
		return fmt.Errorf("ipsec: %w", err)
	}
	return nil
}

// Fetch fetches and decodes the device configuration. Fetch checks every
// field's form; the attach refuses a tunnel this build does not have and an
// NBD server outside the tunnel.
func (d *DeliveredDeviceConfig) Fetch(ctx context.Context) (*NBDOverlayDeviceConfig, error) {
	if d.Fetcher == nil {
		return nil, &MessageError{Msg: "device configuration: no device configuration client is configured"}
	}
	if d.Identity == nil || d.Identity.IDevID == nil {
		return nil, &MessageError{Msg: "device configuration: no IDevID from enroll-01"}
	}
	raw, err := d.Fetcher.FetchDeviceConfig(ctx, d.Identity.IDevID)
	if err != nil {
		return nil, fmt.Errorf("device configuration: %w", err)
	}
	// The document carries the overlay private key in base64; the parsed
	// configuration holds its own decoded copy, so this buffer is zeroed
	// whether or not it parses (the fetcher zeroes its own response buffers).
	// The key's base64 text that json decodes into a Go string is immutable
	// and cannot be zeroed: it is left to the garbage collector.
	defer clear(raw)
	return ParseNBDOverlayDeviceConfig(raw)
}

// ParseNBDOverlayDeviceConfig decodes the "diskless_nbd" object of a
// delivered device configuration. It reads either kind of tunnel in every
// build, and refuses an object that holds both or none.
func ParseNBDOverlayDeviceConfig(raw []byte) (*NBDOverlayDeviceConfig, error) {
	var doc deliveredNBDOverlay
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("device configuration: decode: %w", err)
	}
	if doc.DisklessNBD == nil {
		return nil, &MessageError{Msg: "device configuration: no diskless_nbd section"}
	}
	in := doc.DisklessNBD
	if in.Overlay != nil && in.IPsec != nil {
		return nil, &MessageError{Msg: "device configuration: diskless_nbd holds both overlay and ipsec, want one"}
	}
	if in.Overlay == nil && in.IPsec == nil {
		return nil, &MessageError{Msg: "device configuration: diskless_nbd holds neither overlay nor ipsec"}
	}
	server, serverErr := netip.ParseAddrPort(in.NBDServer)
	cfg := &NBDOverlayDeviceConfig{NBDServer: server, Export: in.Export}
	if in.IPsec != nil {
		if serverErr != nil {
			return nil, badDeviceConfigField("nbd_server", serverErr)
		}
		ipsec, err := in.IPsec.config(server)
		if err != nil {
			return nil, err
		}
		cfg.Tunnel.IPsec = ipsec
		return cfg, nil
	}
	tunnel, err := in.Overlay.config()
	if err != nil {
		return nil, err
	}
	if serverErr != nil {
		// A refused configuration leaves no copy of the private key behind.
		clear(tunnel.PrivateKey)
		return nil, badDeviceConfigField("nbd_server", serverErr)
	}
	cfg.Tunnel = tunnel
	return cfg, nil
}

func badDeviceConfigField(field string, err error) error {
	if err != nil {
		return &MessageError{Msg: fmt.Sprintf("device configuration: invalid %s: %v", field, err)}
	}
	return &MessageError{Msg: "device configuration: invalid " + field}
}

// config checks the IPsec form. The peer is one unicast address and the host
// of the NBD server. The CRLs must parse; their signatures and dates are
// checked against the issuers when the tunnel takes them.
func (d *deliveredIPsec) config(server netip.AddrPort) (*NBDOverlayIPsecConfig, error) {
	peer, err := netip.ParseAddr(d.Peer)
	if err != nil {
		return nil, badDeviceConfigField("ipsec peer", err)
	}
	peer = peer.Unmap()
	if peer.Zone() != "" || !peer.IsGlobalUnicast() {
		return nil, badDeviceConfigField("ipsec peer", &MessageError{Msg: d.Peer + " is not the unicast address of one host"})
	}
	if len(d.CRLs) == 0 {
		return nil, badDeviceConfigField("ipsec crls", &MessageError{Msg: "the peer's revocation cannot be checked without one"})
	}
	for i, der := range d.CRLs {
		if _, err := x509.ParseRevocationList(der); err != nil {
			return nil, badDeviceConfigField(fmt.Sprintf("ipsec crls[%d]", i), err)
		}
	}
	if server.Port() == 0 {
		return nil, badDeviceConfigField("nbd_server", &MessageError{Msg: "no port"})
	}
	cfg := &NBDOverlayIPsecConfig{Peer: peer, Port: server.Port(), CRLs: d.CRLs}
	if err := cfg.covers(server); err != nil {
		return nil, badDeviceConfigField("nbd_server", err)
	}
	return cfg, nil
}

// config decodes the WireGuard form.
func (d *deliveredWireGuard) config() (cfg NBDOverlayTunnelConfig, err error) {
	var priv []byte
	// A configuration refused after the private key was decoded leaves no
	// copy of the key behind.
	defer func() {
		if err != nil {
			clear(priv)
		}
	}()
	name := d.Interface
	if name == "" {
		name = DefaultNBDOverlayInterface
	}
	if !nbdNetIface.MatchString(name) {
		return cfg, badDeviceConfigField("overlay interface", nil)
	}
	priv, err = decodeWireGuardKey(d.PrivateKey)
	if err != nil {
		return cfg, badDeviceConfigField("overlay private_key", err)
	}
	peer, err := decodeWireGuardKey(d.PeerPublicKey)
	if err != nil {
		return cfg, badDeviceConfigField("overlay peer_public_key", err)
	}
	addr, err := netip.ParsePrefix(d.Address)
	if err != nil {
		return cfg, badDeviceConfigField("overlay address", err)
	}
	endpoint, err := netip.ParseAddrPort(d.PeerEndpoint)
	if err != nil {
		return cfg, badDeviceConfigField("overlay peer_endpoint", err)
	}
	routes := make([]netip.Prefix, 0, len(d.Routes))
	for _, r := range d.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return cfg, badDeviceConfigField("overlay routes", err)
		}
		routes = append(routes, p.Masked())
	}
	return NBDOverlayTunnelConfig{
		Name:          name,
		PrivateKey:    priv,
		Address:       addr,
		PeerPublicKey: peer,
		PeerEndpoint:  endpoint,
		Routes:        routes,
	}, nil
}

func decodeWireGuardKey(s string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(k) != wireGuardKeyLen {
		clear(k)
		return nil, fmt.Errorf("key is %d bytes, want %d", len(k), wireGuardKeyLen)
	}
	return k, nil
}
