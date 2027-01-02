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

package transporttest

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/knownhosts"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/ssh/scope"
	filestorage "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/storage/file"
	"golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
)

const (
	sshSwitchHost = "127.0.0.1"
	sshSwitchUser = "admin"
	// PinOwner is the owner of the pins an SSHSwitch records.
	PinOwner = "tor-1"
)

// errUnknownKey is the server's answer to a key that is not the user's.
var errUnknownKey = errors.New("transporttest: unknown public key")

// SSHSwitch is a switch behind an SSH server in this process. It answers each
// command as it was told to and records what reached it.
type SSHSwitch struct {
	tb       testing.TB
	answers  map[string]Answer
	listener net.Listener
	config   *ssh.ServerConfig
	hostKey  ssh.PublicKey
	keyPath  string

	mu       sync.Mutex
	accepted *sync.Cond
	// conns holds the connections by the client's address.
	conns    map[string]*sshConn
	commands []string
}

// sshConn is what the switch saw of one connection.
type sshConn struct {
	net.Conn
	mu          sync.Mutex
	wire        bytes.Buffer
	credentials int
	done        chan struct{}
}

// Read records what the client sent.
func (c *sshConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.wire.Write(p[:n])
	return n, err
}

// Write records what the switch sent.
func (c *sshConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.wire.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

// NewSSHSwitch starts the switch. It stops when the test ends.
func NewSSHSwitch(tb testing.TB, answers map[string]Answer) *SSHSwitch {
	tb.Helper()
	// The switch offers only algorithms that also work in FIPS-only mode.
	return NewSSHSwitchOffering(tb, answers, ssh.Config{
		KeyExchanges: []string{ssh.KeyExchangeECDHP256, ssh.KeyExchangeECDHP384, ssh.KeyExchangeECDHP521},
		Ciphers:      []string{ssh.CipherAES128CTR, ssh.CipherAES192CTR, ssh.CipherAES256CTR},
		MACs:         []string{ssh.HMACSHA256ETM, ssh.HMACSHA512ETM, ssh.HMACSHA256, ssh.HMACSHA512},
	})
}

// NewSSHSwitchOffering starts a switch that offers the given algorithms. It
// stops when the test ends.
func NewSSHSwitchOffering(tb testing.TB, answers map[string]Answer, algorithms ssh.Config) *SSHSwitch {
	tb.Helper()
	keyPath, userKey := newUserKey(tb)
	hostSigner := newHostSigner(tb)

	config := &ssh.ServerConfig{
		Config: algorithms,
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() != sshSwitchUser || !bytes.Equal(key.Marshal(), userKey.Marshal()) {
				return nil, errUnknownKey
			}
			return &ssh.Permissions{}, nil
		},
	}
	config.AddHostKey(hostSigner)

	listener, err := net.Listen("tcp", net.JoinHostPort(sshSwitchHost, "0"))
	if err != nil {
		tb.Fatalf("listen: %v", err)
	}
	s := &SSHSwitch{
		tb:       tb,
		answers:  answers,
		listener: listener,
		config:   config,
		hostKey:  hostSigner.PublicKey(),
		keyPath:  keyPath,
		conns:    map[string]*sshConn{},
	}
	s.accepted = sync.NewCond(&s.mu)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		s.serve()
	}()
	tb.Cleanup(func() {
		_ = listener.Close()
		<-stopped
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range s.conns {
			_ = c.Close()
		}
	})
	return s
}

// Target reaches this switch, whose pin is recorded for PinOwner.
func (s *SSHSwitch) Target() transport.Target {
	return s.target(s.hostKey)
}

// ImpostorTarget reaches this switch while the pin is another switch's.
func (s *SSHSwitch) ImpostorTarget() transport.Target {
	return s.target(newHostSigner(s.tb).PublicKey())
}

// UnprovenTarget reaches this switch, and no pin is recorded.
func (s *SSHSwitch) UnprovenTarget() transport.Target {
	return s.target(nil)
}

func (s *SSHSwitch) target(pinned ssh.PublicKey) transport.Target {
	s.tb.Helper()
	dir := s.tb.TempDir()
	if pinned != nil {
		s.pin(dir, pinned)
	}
	addr, ok := s.listener.Addr().(*net.TCPAddr)
	if !ok {
		s.tb.Fatalf("listener address is a %T", s.listener.Addr())
	}
	return transport.Target{
		Host:           sshSwitchHost,
		Port:           addr.Port,
		User:           sshSwitchUser,
		KeyPath:        s.keyPath,
		KnownHostsPath: filepath.Join(dir, "known_hosts"),
		PinOwner:       PinOwner,
	}
}

func (s *SSHSwitch) pin(dir string, key ssh.PublicKey) {
	s.tb.Helper()
	backend, err := filestorage.New(dir)
	if err != nil {
		s.tb.Fatalf("open pin directory: %v", err)
	}
	store, err := knownhosts.NewBackendStore(backend)
	if err != nil {
		s.tb.Fatalf("open pin store: %v", err)
	}
	pin := knownhosts.PinFromPublicKey(sshSwitchHost, scope.Service, PinOwner, key, "manual")
	if err := store.Add(context.Background(), pin); err != nil {
		s.tb.Fatalf("add pin: %v", err)
	}
}

// Observe waits until every connection made so far has ended and returns what
// the switch saw. The caller has closed its sessions.
func (s *SSHSwitch) Observe() Observation {
	s.tb.Helper()
	// Connections are accepted in the order they were made, so once this
	// one is in, so is every earlier one.
	last, err := net.Dial("tcp", s.listener.Addr().String())
	if err != nil {
		s.tb.Fatalf("dial the test switch: %v", err)
	}
	addr := last.LocalAddr().String()
	s.mu.Lock()
	for s.conns[addr] == nil {
		s.accepted.Wait()
	}
	delete(s.conns, addr)
	conns := make([]*sshConn, 0, len(s.conns))
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	_ = last.Close()

	seen := Observation{Connections: len(conns)}
	for _, c := range conns {
		<-c.done
		c.mu.Lock()
		seen.Credentials += c.credentials
		seen.Wire = append(seen.Wire, c.wire.Bytes()...)
		c.mu.Unlock()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	seen.Commands = slices.Clone(s.commands)
	return seen
}

func (s *SSHSwitch) serve() {
	for {
		raw, err := s.listener.Accept()
		if err != nil {
			return
		}
		c := &sshConn{Conn: raw, done: make(chan struct{})}
		s.mu.Lock()
		s.conns[raw.RemoteAddr().String()] = c
		s.accepted.Broadcast()
		s.mu.Unlock()
		go s.handle(c)
	}
}

func (s *SSHSwitch) handle(c *sshConn) {
	defer close(c.done)
	defer func() { _ = c.Close() }()

	// Every authentication request counts, the one without a method that
	// names the user included: it comes after the switch has proved itself.
	config := *s.config
	config.AuthLogCallback = func(ssh.ConnMetadata, string, error) {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.credentials++
	}
	conn, channels, requests, err := ssh.NewServerConn(c, &config)
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(requests)
	for incoming := range channels {
		if incoming.ChannelType() != "session" {
			_ = incoming.Reject(ssh.UnknownChannelType, "only sessions")
			continue
		}
		channel, channelRequests, err := incoming.Accept()
		if err != nil {
			return
		}
		s.exec(channel, channelRequests)
	}
}

// exec answers the one exec request of a session channel.
func (s *SSHSwitch) exec(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer func() { _ = channel.Close() }()
	for request := range requests {
		var payload struct{ Command string }
		if request.Type != "exec" || ssh.Unmarshal(request.Payload, &payload) != nil {
			_ = request.Reply(false, nil)
			continue
		}
		s.mu.Lock()
		s.commands = append(s.commands, payload.Command)
		s.mu.Unlock()
		_ = request.Reply(true, nil)

		answer := s.answers[payload.Command]
		_, _ = io.WriteString(channel, answer.Stdout)
		_, _ = io.WriteString(channel.Stderr(), answer.Stderr)
		status := struct{ Status uint32 }{}
		if answer.Fails {
			status.Status = 1
		}
		_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(&status))
		return
	}
}

func newHostSigner(tb testing.TB) ssh.Signer {
	tb.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("generate host key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		tb.Fatalf("host key signer: %v", err)
	}
	return signer
}

// newUserKey writes a new private key to a file and returns its path and its
// public half.
func newUserKey(tb testing.TB) (string, ssh.PublicKey) {
	tb.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		tb.Fatalf("generate user key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		tb.Fatalf("marshal user key: %v", err)
	}
	path := filepath.Join(tb.TempDir(), "id_ed25519")
	block := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		tb.Fatalf("write user key: %v", err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		tb.Fatalf("user public key: %v", err)
	}
	return path, key
}
