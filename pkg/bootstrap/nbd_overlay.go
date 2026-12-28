// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package bootstrap

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/jeremyhahn/go-trusted-platform/pkg/bootstrap/container"
)

const (
	// nbdOverlayConfigKey is the key of a device profile's config that the
	// initrd of a diskless-nbd node reads its overlay from.
	nbdOverlayConfigKey = "diskless_nbd"

	// nbdOverlayPort is the UDP port of the boot server's end of the overlay.
	nbdOverlayPort uint16 = 51820

	// nbdExportPort is nbd.DefaultPort: that package compiles only with the
	// nbd build tag, and this one without it too.
	nbdExportPort uint16 = 10809

	// nbdOverlayStateFile holds a node's overlay key and address under
	// <backups_dir>/<hostname>, so that every run gives the node the same.
	nbdOverlayStateFile = "nbd-overlay.json"
)

// DeployerNBDConfig is the overlay network that carries the root volumes of
// the diskless-nbd nodes. The boot server is its hub and has the network's
// first host address.
type DeployerNBDConfig struct {
	// OverlayKey is a file:// reference to the hub's private key: 32 bytes
	// in base64, as `wg genkey` prints it. A relative path is resolved
	// against bootstrap.yaml's directory at load time.
	OverlayKey string `yaml:"overlay_key,omitempty" secret:"true"`

	// OverlayNetwork is the overlay's network in CIDR form. No other network
	// a node reaches may overlap it.
	OverlayNetwork string `yaml:"overlay_network,omitempty"`
}

// resolveOverlayKeyPath makes the path of a file:// OverlayKey absolute,
// relative to dir. Every other value is left for loadNBDOverlay to refuse.
func (c *DeployerNBDConfig) resolveOverlayKeyPath(dir string) error {
	path, ok := strings.CutPrefix(c.OverlayKey, SchemeFile)
	if !ok || path == "" {
		return nil
	}
	path, err := expandHome(path)
	if err != nil {
		return err
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	c.OverlayKey = SchemeFile + path
	return nil
}

// nbdOverlay is the overlay of one bootstrap: the hub and every
// diskless-nbd node, by hostname.
type nbdOverlay struct {
	network  netip.Prefix
	hub      netip.Addr
	hubKey   *ecdh.PublicKey
	endpoint netip.AddrPort
	nodes    map[string]nbdOverlayNode
}

// nbdOverlayNode is one node's end of the overlay.
type nbdOverlayNode struct {
	key     *ecdh.PrivateKey
	address netip.Addr
}

// nbdOverlayState is the content of nbdOverlayStateFile.
type nbdOverlayState struct {
	PrivateKey string     `json:"private_key"`
	Address    netip.Addr `json:"address"`
}

// loadNBDOverlay returns the overlay of cfg's diskless-nbd nodes, or nil when
// it has none. A node keeps the key and the address an earlier run gave it; a
// new node gets a new key and the lowest free address, and both are stored
// before they are used.
func loadNBDOverlay(cfg *BootstrapConfig) (*nbdOverlay, error) {
	var hostnames []string
	for i := range cfg.Nodes {
		if cfg.Nodes[i].EffectiveBootModel() == BootModelDisklessNBD {
			hostnames = append(hostnames, cfg.Nodes[i].Hostname)
		}
	}
	if len(hostnames) == 0 {
		return nil, nil
	}

	o, err := newNBDOverlayHub(&cfg.Deployer)
	if err != nil {
		return nil, err
	}
	backupsDir, err := cfg.EffectiveBackupsDir()
	if err != nil {
		return nil, err
	}

	taken := map[netip.Addr]bool{o.hub: true}
	var unaddressed []string
	for _, hostname := range hostnames {
		node, readErr := readNBDOverlayNode(nbdOverlayStatePath(backupsDir, hostname))
		if readErr != nil {
			return nil, ErrNBDOverlayState{Hostname: hostname, Cause: readErr}
		}
		if !o.assignable(node.address) || taken[node.address] {
			node.address = netip.Addr{}
			unaddressed = append(unaddressed, hostname)
		} else {
			taken[node.address] = true
		}
		o.nodes[hostname] = node
	}

	next := o.hub
	for _, hostname := range unaddressed {
		for taken[next] {
			next = next.Next()
		}
		if !o.assignable(next) {
			return nil, ErrNBDOverlayNetworkFull{Network: o.network.String(), Nodes: len(hostnames)}
		}
		taken[next] = true
		node := o.nodes[hostname]
		node.address = next
		if node.key == nil {
			if node.key, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
				return nil, ErrNBDOverlayState{Hostname: hostname, Cause: err}
			}
		}
		if err := writeNBDOverlayNode(nbdOverlayStatePath(backupsDir, hostname), node); err != nil {
			return nil, ErrNBDOverlayState{Hostname: hostname, Cause: err}
		}
		o.nodes[hostname] = node
	}
	return o, nil
}

// newNBDOverlayHub reads the hub's side of the overlay from the deployer's
// settings.
func newNBDOverlayHub(d *DeployerConfig) (*nbdOverlay, error) {
	if d.NBD.OverlayNetwork == "" {
		return nil, ErrMissingRequiredField{Field: "deployer.nbd.overlay_network"}
	}
	network, err := netip.ParsePrefix(d.NBD.OverlayNetwork)
	if err != nil {
		return nil, ErrInvalidConfig{Field: "deployer.nbd.overlay_network", Reason: err.Error()}
	}
	if d.BootstrapServerIP == "" {
		return nil, ErrMissingRequiredField{Field: "deployer.bootstrap_server_ip"}
	}
	server, err := netip.ParseAddr(d.BootstrapServerIP)
	if err != nil {
		return nil, ErrInvalidConfig{Field: "deployer.bootstrap_server_ip", Reason: err.Error()}
	}
	key, err := readNBDOverlayHubKey(d.NBD.OverlayKey)
	if err != nil {
		return nil, err
	}

	o := &nbdOverlay{
		network:  network.Masked(),
		hubKey:   key.PublicKey(),
		endpoint: netip.AddrPortFrom(server, nbdOverlayPort),
		nodes:    make(map[string]nbdOverlayNode),
	}
	o.hub = o.network.Addr().Next()
	if !o.assignable(o.hub) {
		return nil, ErrInvalidConfig{
			Field:  "deployer.nbd.overlay_network",
			Reason: o.network.String() + " has no address for the boot server",
		}
	}
	return o, nil
}

// readNBDOverlayHubKey reads the hub's private key from its file reference.
// No error carries the value of the setting: it may be a key by mistake.
func readNBDOverlayHubKey(ref string) (*ecdh.PrivateKey, error) {
	const field = "deployer.nbd.overlay_key"
	if ref == "" {
		return nil, ErrMissingRequiredField{Field: field}
	}
	path, ok := strings.CutPrefix(ref, SchemeFile)
	if !ok || path == "" {
		return nil, ErrInvalidConfig{Field: field, Reason: "must be a " + SchemeFile + " reference to the key's file"}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, ErrInvalidConfig{Field: field, Reason: err.Error()}
	}
	key, err := parseNBDOverlayKey(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, ErrInvalidConfig{Field: field, Reason: err.Error()}
	}
	return key, nil
}

// assignable reports whether addr is a host address of the overlay network:
// inside it, and neither its network address nor its IPv4 broadcast address.
func (o *nbdOverlay) assignable(addr netip.Addr) bool {
	if !addr.IsValid() || !o.network.Contains(addr) || addr == o.network.Addr() {
		return false
	}
	return !addr.Is4() || o.network.Contains(addr.Next())
}

// deviceConfig returns the object the initrd of the node reads from its
// device profile. It holds the node's private key: it goes into the profile
// and nowhere else.
func (o *nbdOverlay) deviceConfig(hostname string) (map[string]interface{}, error) {
	node, ok := o.nodes[hostname]
	if !ok {
		return nil, ErrNBDOverlayUnknownNode{Hostname: hostname}
	}
	return map[string]interface{}{
		"overlay": map[string]interface{}{
			"private_key":     base64.StdEncoding.EncodeToString(node.key.Bytes()),
			"address":         netip.PrefixFrom(node.address, node.address.BitLen()).String(),
			"peer_public_key": base64.StdEncoding.EncodeToString(o.hubKey.Bytes()),
			"peer_endpoint":   o.endpoint.String(),
			"routes":          []string{o.network.String()},
		},
		"nbd_server": netip.AddrPortFrom(o.hub, nbdExportPort).String(),
		// The boot server names a node's export after its hostname.
		"export": hostname,
	}, nil
}

// peer returns what the boot server knows of the node: its public key and
// its overlay address.
func (o *nbdOverlay) peer(hostname string) (*container.NBDPeer, error) {
	node, ok := o.nodes[hostname]
	if !ok {
		return nil, ErrNBDOverlayUnknownNode{Hostname: hostname}
	}
	return &container.NBDPeer{
		PublicKey: base64.StdEncoding.EncodeToString(node.key.PublicKey().Bytes()),
		Address:   node.address.String(),
	}, nil
}

// addNBDPeers gives each diskless-nbd node of infos the peer data the boot
// server serves its root volume by.
func addNBDPeers(cfg *BootstrapConfig, infos []container.DiscoveredNodeInfo) error {
	overlay, err := loadNBDOverlay(cfg)
	if err != nil {
		return err
	}
	for i := range infos {
		if infos[i].BootModel != BootModelDisklessNBD {
			continue
		}
		if overlay == nil {
			return ErrNBDOverlayUnknownNode{Hostname: infos[i].Hostname}
		}
		if infos[i].NBDPeer, err = overlay.peer(infos[i].Hostname); err != nil {
			return err
		}
	}
	return nil
}

func nbdOverlayStatePath(backupsDir, hostname string) string {
	return filepath.Join(backupsDir, hostname, nbdOverlayStateFile)
}

// readNBDOverlayNode reads a node's stored key and address. A node with no
// file yet is the zero value.
func readNBDOverlayNode(path string) (nbdOverlayNode, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nbdOverlayNode{}, nil
	}
	if err != nil {
		return nbdOverlayNode{}, err
	}
	var state nbdOverlayState
	if err := json.Unmarshal(data, &state); err != nil {
		return nbdOverlayNode{}, err
	}
	key, err := parseNBDOverlayKey(state.PrivateKey)
	if err != nil {
		return nbdOverlayNode{}, err
	}
	return nbdOverlayNode{key: key, address: state.Address}, nil
}

// writeNBDOverlayNode stores a node's key and address, readable by the
// operator only. The file is complete or absent, never cut short.
func writeNBDOverlayNode(path string, node nbdOverlayNode) error {
	data, err := json.Marshal(nbdOverlayState{
		PrivateKey: base64.StdEncoding.EncodeToString(node.key.Bytes()),
		Address:    node.address,
	})
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, bmcBackupDirMode); err != nil {
		return err
	}
	// os.CreateTemp makes the file with mode 0600.
	f, err := os.CreateTemp(dir, nbdOverlayStateFile+".*")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

// parseNBDOverlayKey decodes a private key. Its error never quotes the text.
func parseNBDOverlayKey(text string) (*ecdh.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return nil, ErrNBDOverlayKey{}
	}
	key, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return nil, ErrNBDOverlayKey{}
	}
	return key, nil
}
