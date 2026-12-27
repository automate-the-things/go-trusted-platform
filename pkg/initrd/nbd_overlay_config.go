package initrd

import (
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
// IDevID that step kept, so the overlay keys and peers come only from the
// configuration delivered to the enrolled node.
//
// The overlay part of the document is its "diskless_nbd" object:
//
//	{"diskless_nbd": {
//	  "overlay": {"interface": "wg-nbd", "private_key": "<base64>",
//	    "address": "198.51.100.7/32", "peer_public_key": "<base64>",
//	    "peer_endpoint": "192.0.2.1:51820", "routes": ["198.51.100.0/24"]},
//	  "nbd_server": "198.51.100.1:10809", "export": "node-7-root"}}
type DeliveredDeviceConfig struct {
	Fetcher  DeviceConfigFetcher
	Identity *ACMEIdentityEnroll
}

type deliveredNBDOverlay struct {
	DisklessNBD *struct {
		Overlay struct {
			Interface     string   `json:"interface"`
			PrivateKey    string   `json:"private_key"`
			Address       string   `json:"address"`
			PeerPublicKey string   `json:"peer_public_key"`
			PeerEndpoint  string   `json:"peer_endpoint"`
			Routes        []string `json:"routes"`
		} `json:"overlay"`
		NBDServer string `json:"nbd_server"`
		Export    string `json:"export"`
	} `json:"diskless_nbd"`
}

// Fetch fetches and decodes the device configuration. The attach validates
// the NBD target against the routes; Fetch checks every field's form.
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
// delivered device configuration.
func ParseNBDOverlayDeviceConfig(raw []byte) (cfg *NBDOverlayDeviceConfig, err error) {
	var doc deliveredNBDOverlay
	var priv []byte
	// A configuration refused after the private key was decoded leaves no
	// copy of the key behind.
	defer func() {
		if err != nil {
			clear(priv)
		}
	}()
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("device configuration: decode: %w", err)
	}
	if doc.DisklessNBD == nil {
		return nil, &MessageError{Msg: "device configuration: no diskless_nbd section"}
	}
	in := doc.DisklessNBD
	bad := func(field string, err error) error {
		if err != nil {
			return &MessageError{Msg: fmt.Sprintf("device configuration: invalid %s: %v", field, err)}
		}
		return &MessageError{Msg: "device configuration: invalid " + field}
	}

	name := in.Overlay.Interface
	if name == "" {
		name = DefaultNBDOverlayInterface
	}
	if !nbdNetIface.MatchString(name) {
		return nil, bad("overlay interface", nil)
	}
	priv, err = decodeWireGuardKey(in.Overlay.PrivateKey)
	if err != nil {
		return nil, bad("overlay private_key", err)
	}
	peer, err := decodeWireGuardKey(in.Overlay.PeerPublicKey)
	if err != nil {
		return nil, bad("overlay peer_public_key", err)
	}
	addr, err := netip.ParsePrefix(in.Overlay.Address)
	if err != nil {
		return nil, bad("overlay address", err)
	}
	endpoint, err := netip.ParseAddrPort(in.Overlay.PeerEndpoint)
	if err != nil {
		return nil, bad("overlay peer_endpoint", err)
	}
	routes := make([]netip.Prefix, 0, len(in.Overlay.Routes))
	for _, r := range in.Overlay.Routes {
		p, err := netip.ParsePrefix(r)
		if err != nil {
			return nil, bad("overlay routes", err)
		}
		routes = append(routes, p.Masked())
	}
	server, err := netip.ParseAddrPort(in.NBDServer)
	if err != nil {
		return nil, bad("nbd_server", err)
	}
	return &NBDOverlayDeviceConfig{
		Tunnel: NBDOverlayTunnelConfig{
			Name:          name,
			PrivateKey:    priv,
			Address:       addr,
			PeerPublicKey: peer,
			PeerEndpoint:  endpoint,
			Routes:        routes,
		},
		NBDServer: server,
		Export:    in.Export,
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
