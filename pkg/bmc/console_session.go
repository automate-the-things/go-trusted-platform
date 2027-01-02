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

package bmc

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
)

// ccPayloadActiveElsewhere is the completion code of Activate Payload that
// says the payload is already active on another session (IPMI 2.0 Table 24-2).
const ccPayloadActiveElsewhere = 0x80

// ccPayloadAlreadyDeactivated is the completion code of Deactivate Payload
// that says the payload was not active any more (IPMI 2.0 Table 24-4).
const ccPayloadAlreadyDeactivated = 0x80

// Console is the open serial console of one machine. Close may be called more
// than once and unblocks a Read.
type Console interface {
	io.ReadWriteCloser
	// SendBreak sends a serial break to the machine.
	SendBreak() error
}

// consoleSessions holds the controllers whose serial console this process has
// open. A controller serves one console at a time, so the daemon's console
// stream and the boot transcript of the installer claim it here.
var consoleSessions = struct {
	mu   sync.Mutex
	held map[string]struct{}
}{held: make(map[string]struct{})}

// ClaimConsole claims the one serial console session of the machine config
// names. A console that is already claimed is ErrConsoleInUse. The caller
// calls release when its session has ended; a second release does nothing.
func ClaimConsole(config *Config) (release func(), err error) {
	if config == nil {
		return nil, ErrNilConfig{}
	}
	key := consoleKey(config)
	consoleSessions.mu.Lock()
	defer consoleSessions.mu.Unlock()
	if _, held := consoleSessions.held[key]; held {
		return nil, ErrConsoleInUse{}
	}
	consoleSessions.held[key] = struct{}{}
	return sync.OnceFunc(func() {
		consoleSessions.mu.Lock()
		defer consoleSessions.mu.Unlock()
		delete(consoleSessions.held, key)
	}), nil
}

// consoleKey names the controller of config, so that two spellings of one
// address are one machine.
func consoleKey(config *Config) string {
	host := strings.ToLower(strings.Trim(strings.TrimSpace(config.Address), "[]"))
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.Unmap().String()
	}
	port := config.Port
	if port == 0 {
		port = ipmiDefaultPort
	}
	return net.JoinHostPort(strings.TrimSuffix(host, "."), strconv.Itoa(int(port)))
}

// profileEndpoint returns the store of the profiles and the config of profileID,
// without reading the account or contacting the controller. Its account is not
// the one to sign in with. A store that cannot do so is ErrConsoleProfileStore.
func (s *Service) profileEndpoint(ctx context.Context, profileID uint64) (ProfileEndpointStore, *Config, error) {
	if s.profiles == nil {
		return nil, nil, ErrProfileNotFound{ProfileID: profileID}
	}
	store, ok := s.profiles.(ProfileEndpointStore)
	if !ok {
		return nil, nil, ErrConsoleProfileStore{}
	}
	config, err := store.Endpoint(ctx, profileID)
	if err != nil {
		return nil, nil, err
	}
	if config == nil {
		return nil, nil, ErrNilConfig{}
	}
	return store, config, nil
}

// OpenConsole opens the serial console of the given profile ID's machine. It
// claims the machine's one console session, then calls admit with the
// controller's address, and only then contacts the controller: an error of
// admit ends the call with nothing sent. The console closes when ctx ends,
// when a read or a write fails, and when the caller closes it; each of them
// frees the session.
func (s *Service) OpenConsole(ctx context.Context, profileID uint64, admit func(address string) error) (Console, error) {
	store, current, err := s.profileEndpoint(ctx, profileID)
	if err != nil {
		return nil, err
	}
	// The store may use its config again for another machine. The machine that
	// is claimed is the one that is admitted and that the account is for.
	endpoint := *current
	if endpoint.Protocol == ProtocolRedfish {
		return nil, ErrNoConsole{Protocol: endpoint.Protocol}
	}
	release, err := ClaimConsole(&endpoint)
	if err != nil {
		return nil, err
	}
	if err := admit(endpoint.Address); err != nil {
		release()
		return nil, err
	}
	// The account is read only now: a credential that a rotation left
	// uncertain is settled by signing in to the controller, which must be the
	// one that was claimed and admitted.
	sameMachine := func(current *Config) error {
		if current == nil {
			return ErrNilConfig{}
		}
		if consoleKey(current) != consoleKey(&endpoint) || current.Protocol != endpoint.Protocol {
			return ErrConsoleMachineChanged{ProfileID: profileID}
		}
		return nil
	}
	account, err := store.Account(ctx, profileID, sameMachine)
	if err != nil {
		release()
		return nil, err
	}
	if account == nil {
		release()
		return nil, ErrNilConfig{}
	}
	// The client signs in to the machine of the copy that is checked here.
	config := *account
	if err := sameMachine(&config); err != nil {
		release()
		return nil, err
	}
	// The console takes over its client's connection, so it never shares the
	// client the other operations of the profile use.
	client, err := s.factory.NewClient(&config)
	if err != nil {
		release()
		return nil, err
	}
	sol, err := client.Console(ctx)
	if err != nil {
		closeErr := client.Close()
		release()
		return nil, errors.Join(consoleOpenError(err, config.Protocol), closeErr)
	}
	console := &serviceConsole{sol: sol}
	console.closeOnce = sync.OnceValue(func() error {
		defer release()
		return errors.Join(sol.Close(), client.Close())
	})
	console.detach = context.AfterFunc(ctx, func() {
		if err := console.closeOnce(); err != nil {
			s.logger.Warn("bmc: console close failed", "profile_id", profileID, "error", err)
		}
	})
	return console, nil
}

// consoleOpenError returns the typed error of a console that did not open: a
// console another program holds on the controller is ErrConsoleInUse, and a
// client without a console is ErrNoConsole.
func consoleOpenError(err error, protocol Protocol) error {
	var completion ErrCompletionCode
	if errors.As(err, &completion) && completion.Command == cmdActivatePayload && completion.Code == ccPayloadActiveElsewhere {
		return ErrConsoleInUse{}
	}
	if errors.As(err, new(ErrUnsupportedOperation)) {
		return ErrNoConsole{Protocol: protocol}
	}
	return err
}

// serviceConsole is a console OpenConsole opened: the SOL session, its client
// and the claim on the machine, which closeOnce ends together.
type serviceConsole struct {
	sol       *SOLSession
	closeOnce func() error
	// detach stops the close that the end of the context runs.
	detach func() bool
}

// Read returns console output. A failed read closes the console.
func (c *serviceConsole) Read(p []byte) (int, error) {
	n, err := c.sol.Read(p)
	return n, c.closeOn(err)
}

// Write sends console input. A failed write closes the console.
func (c *serviceConsole) Write(p []byte) (int, error) {
	n, err := c.sol.Write(p)
	return n, c.closeOn(err)
}

// SendBreak sends a serial break. A failed break closes the console.
func (c *serviceConsole) SendBreak() error {
	return c.closeOn(c.sol.SendBreak())
}

// closeOn closes the console when err ended it, and returns err as it is: an
// io.EOF stays the io.EOF its caller compares with.
func (c *serviceConsole) closeOn(err error) error {
	if err == nil {
		return nil
	}
	if closeErr := c.Close(); closeErr != nil && !errors.Is(err, io.EOF) {
		return errors.Join(err, closeErr)
	}
	return err
}

// Close ends the session on the controller and frees the machine's console.
func (c *serviceConsole) Close() error {
	c.detach()
	return c.closeOnce()
}
