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

// Package transport carries a switch driver's command lines to a switch and
// gives back what the switch answered. It knows no VLAN and no port: what to
// say is the driver's work, how it gets there is the transport's.
//
// A transport is registered by name. SSH is the first one. Every transport
// proves the switch before it sends a credential, and is encrypted; the
// conformance suite in transporttest asks both of each transport.
package transport

import (
	"context"
	"sync"
)

// Target says which switch to reach and with what. The fields name files and
// never hold a secret.
type Target struct {
	// Host is the switch's management address, without a port.
	Host string
	// Port is the management port; 0 is the transport's usual one.
	Port int
	// User is the account on the switch.
	User string
	// KeyPath is the file of the private key that proves the user.
	KeyPath string
	// KnownHostsPath lies in the directory that holds the pinned host keys.
	KnownHostsPath string
	// PinOwner is the owner the switch's pin is stored under. The driver
	// chooses it: the switch's name in pkg/switch, its ID in a fabric.
	PinOwner string
}

// Result is what the switch answered to one command.
type Result struct {
	Command string
	Stdout  []byte
	Stderr  []byte
	// Err is set when the command failed or did not reach the switch.
	Err error
}

// Session is an open connection to one switch. It must not be used
// concurrently.
type Session interface {
	// Execute sends the commands in their order and gives one result for
	// each. A command that fails has its error in its own result, and the
	// ones after it are still sent: whether to stop is the driver's
	// decision, which sends one command at a time when it wants to. When
	// ctx ends, the commands not yet sent are not sent, and the results so
	// far come back with the context's error.
	Execute(ctx context.Context, commands []string) ([]Result, error)
	// Close ends the connection and destroys the credential it holds. A
	// second call does nothing.
	Close() error
}

// Transport opens sessions. It is used concurrently.
type Transport interface {
	// Open connects to the target. The switch has proved itself and the
	// connection is encrypted before a credential is sent; when that is not
	// possible Open returns an error and no session.
	Open(ctx context.Context, target Target) (Session, error)
}

// registry holds transports by name.
type registry struct {
	mu         sync.RWMutex
	transports map[string]Transport
}

// transports is the registry of the process. It starts with SSH.
var transports = &registry{transports: map[string]Transport{SSH: newSSHTransport()}}

// Register makes a transport available by name. A name that is taken is
// refused, so no package can replace the transport of another.
func Register(name string, t Transport) error {
	return transports.register(name, t)
}

// Get returns the transport registered by name.
func Get(name string) (Transport, error) {
	return transports.get(name)
}

// Configured returns the transport that the setting transport of a switch
// names. A switch without the setting is reached over SSH.
func Configured(setting string) (Transport, error) {
	if setting == "" {
		setting = SSH
	}
	return Get(setting)
}

func (r *registry) register(name string, t Transport) error {
	if name == "" {
		return ErrInvalidRegistration{Name: name, Reason: "the name must not be empty"}
	}
	if t == nil {
		return ErrInvalidRegistration{Name: name, Reason: "the transport must not be nil"}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, taken := r.transports[name]; taken {
		return ErrAlreadyRegistered{Name: name}
	}
	r.transports[name] = t
	return nil
}

func (r *registry) get(name string) (Transport, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.transports[name]
	if !ok {
		return nil, ErrUnknownTransport{Name: name}
	}
	return t, nil
}
