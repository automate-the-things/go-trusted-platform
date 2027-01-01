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

package transport

import (
	"context"
	"os"
	"path/filepath"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/secure"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/keys"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/knownhosts"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/scope"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/session"
	filestorage "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/storage/file"
)

// SSH is the name of the SSH transport.
const SSH = "ssh"

// hostKeyScope is the ownership scope under which physical-switch host-key
// pins are stored. Switches are infrastructure assets, so service scope is
// the natural fit; every driver family addresses a switch's pin this way.
const hostKeyScope = scope.Service

// sshTransport reaches a switch over the xkms SSH stack: the private key is
// sealed in an enclave, and the switch's host key is compared with the pin
// recorded beforehand. There is no trust-on-first-use path.
type sshTransport struct {
	loadKey  func(ctx context.Context, path string) (*keys.Key, error)
	openPins func(path string) (knownhosts.Store, error)
	dial     func(ctx context.Context, req session.DialRequest) (session.Session, error)
}

func newSSHTransport() *sshTransport {
	return &sshTransport{
		loadKey:  loadSSHKey,
		openPins: newKnownHostsStore,
		dial:     session.Dial,
	}
}

// Open dials the switch and returns a connected session. The private key at
// target.KeyPath is sealed into a secure.Buffer before parsing, and
// session.Dial performs the TCP dial, SSH handshake, and host-key
// verification against the pins in a single call.
//
// It fails closed when the switch has no pin: nothing is dialed. Operators
// record the pin envelopes in the known_hosts directory beforehand.
func (t *sshTransport) Open(ctx context.Context, target Target) (Session, error) {
	if target.KeyPath == "" {
		return nil, ErrInvalidTarget{Field: "ssh_key", Reason: "must be set"}
	}
	if target.KnownHostsPath == "" {
		return nil, ErrInvalidTarget{
			Field:  "known_hosts_path",
			Reason: "must be set; switch SSH requires pinned host keys",
		}
	}

	key, err := t.loadKey(ctx, target.KeyPath)
	if err != nil {
		return nil, ErrKeyLoad{Path: target.KeyPath, Cause: err}
	}
	// The session takes ownership of the key when the dial succeeds; on
	// every other path it is ours to destroy.
	handedOver := false
	defer func() {
		if !handedOver {
			key.Destroy()
		}
	}()

	pins, err := t.openPins(target.KnownHostsPath)
	if err != nil {
		return nil, ErrPinStore{Path: target.KnownHostsPath, Cause: err}
	}
	// The handshake looks the same pin up again and compares it. Asking
	// first keeps a switch without a pin from being dialed at all.
	if _, err := pins.Get(ctx, hostKeyScope, target.PinOwner, target.Host); err != nil {
		return nil, ErrNoPin{Host: target.Host, Owner: target.PinOwner, Cause: err}
	}

	sess, err := t.dial(ctx, session.DialRequest{
		Host:            target.Host,
		Port:            target.Port,
		User:            target.User,
		Key:             key,
		HostKeyScope:    hostKeyScope,
		HostKeyOwner:    target.PinOwner,
		KnownHostsStore: pins,
	})
	if err != nil {
		return nil, ErrConnectionFailed{Host: target.Host, Cause: err}
	}
	handedOver = true
	return &sshSession{sess: sess}, nil
}

// sshSession runs each command in an exec channel of its own on one SSH
// connection.
type sshSession struct {
	sess session.Session
}

// Execute implements Session.
func (s *sshSession) Execute(ctx context.Context, commands []string) ([]Result, error) {
	results := make([]Result, 0, len(commands))
	for _, command := range commands {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		stdout, stderr, err := s.sess.Run(ctx, command)
		results = append(results, Result{Command: command, Stdout: stdout, Stderr: stderr, Err: err})
	}
	return results, nil
}

// Close terminates the SSH session, which destroys the enclave-backed key.
func (s *sshSession) Close() error {
	if s.sess != nil {
		return s.sess.Close()
	}
	return nil
}

// loadSSHKey reads the PEM-encoded private key at path, seals it into an
// enclave-backed Buffer, and parses it via keys.ParsePEM. The returned
// *keys.Key owns its enclave; callers MUST Destroy it on any failure path
// that does not hand the key to a Session.
func loadSSHKey(ctx context.Context, path string) (*keys.Key, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	buf, err := secure.NewBufferFromBytes(data)
	if err != nil {
		return nil, err
	}
	defer buf.Destroy()
	return keys.ParsePEM(ctx, buf, nil)
}

// newKnownHostsStore constructs a known_hosts BackendStore rooted in the
// directory containing path. The legacy flat OpenSSH known_hosts file is not
// consumed by the known_hosts API (which expects per-pin envelopes);
// operators pre-populate the directory with pin envelopes.
func newKnownHostsStore(path string) (knownhosts.Store, error) {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	backend, err := filestorage.New(dir)
	if err != nil {
		return nil, err
	}
	return knownhosts.NewBackendStore(backend)
}
