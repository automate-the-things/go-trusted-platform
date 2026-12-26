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

package workloadpolicy

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ct"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/ovs"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy/zoneflows"
)

// zoneOwner is the ct.ZoneAllocator owner of the ports' conntrack zones.
const zoneOwner = "workload-policy"

// cleanupTimeout bounds the flow removal after a failure. It does not end
// with the caller's context: an attach that timed out is cleaned up too.
const cleanupTimeout = 30 * time.Second

// ErrFlowInstall is returned when the switch did not take a port's flows.
type ErrFlowInstall struct {
	Port PortRef
	Err  error
}

// Error implements the error interface.
func (e ErrFlowInstall) Error() string {
	return fmt.Sprintf("workloadpolicy: flows of port %d on bridge %q not installed: %v", e.Port.OFPort, e.Port.Bridge, e.Err)
}

// Unwrap returns the cause.
func (e ErrFlowInstall) Unwrap() error {
	return e.Err
}

// ErrPortNotAdmitted is returned for a change to a port that is not admitted
// as given: never admitted, closed, or admitted for another instance.
type ErrPortNotAdmitted struct {
	Port PortRef
}

// Error implements the error interface.
func (e ErrPortNotAdmitted) Error() string {
	return fmt.Sprintf("workloadpolicy: port %d (%s) on bridge %q is not admitted", e.Port.OFPort, e.Port.mac(), e.Port.Bridge)
}

// ErrMACInUse is returned for a port whose MAC address another admitted port
// of the bridge has: the flows to the two could not be told apart.
type ErrMACInUse struct {
	Port PortRef

	// OFPort is the admitted port that has the address.
	OFPort uint32
}

// Error implements the error interface.
func (e ErrMACInUse) Error() string {
	return fmt.Sprintf("workloadpolicy: port %d on bridge %q: MAC address %s is in use at port %d", e.Port.OFPort, e.Port.Bridge, e.Port.mac(), e.OFPort)
}

// portKey is what the switch knows a port by.
type portKey struct {
	bridge string
	ofPort uint32
}

func keyOf(p PortRef) portKey {
	return portKey{bridge: p.Bridge, ofPort: p.OFPort}
}

// String is the port's key in the zone allocator.
func (k portKey) String() string {
	return fmt.Sprintf("%s/%d", k.bridge, k.ofPort)
}

// portState is what the enforcer knows of a port that has its flows.
type portState struct {
	ref PortRef

	// admitted is false once the port is closed.
	admitted bool
}

// Enforcer installs and removes the compiled flows of instance ports. It
// decides nothing: Admit is for a port whose instance passed the attestation
// gate. Its state is in memory and in OVS only.
//
// Each port has a cookie owner of its own, CookieOwner with the port's
// conntrack zone below it, and a flow generation under that, so the flows of
// one port are replaced and removed without a look at any other's.
type Enforcer struct {
	flows   policy.FlowController
	zones   *ct.ZoneAllocator
	sweeper ovs.FlowSweeper

	mu    sync.Mutex
	ports map[portKey]portState
}

// NewEnforcer returns an enforcer without ports. zones must be the allocator
// every conntrack user of the bridges shares, restored before the first call
// when it has a persister: a port's zone tells its flows from another port's.
func NewEnforcer(fc policy.FlowController, zones *ct.ZoneAllocator, sweeper ovs.FlowSweeper) *Enforcer {
	return &Enforcer{flows: fc, zones: zones, sweeper: sweeper, ports: make(map[portKey]portState)}
}

// Admit installs the default deny and the allow flows of p in one
// transaction, and removes what an earlier process left at the port. An
// admitted packet ends in t, the terminal of the port's bridge.
//
// On an error a new port has no flow left, and the caller must fail the
// attach and remove the port: without flows its traffic is not policed. A
// port that already had flows, a closed one for example, keeps its deny flows.
func (e *Enforcer) Admit(ctx context.Context, p PortPolicy, t zoneflows.Terminal) error {
	if err := p.Port.validate(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	key := keyOf(p.Port)
	for other, s := range e.ports {
		if other != key && other.bridge == key.bridge && s.admitted && s.ref.MAC == p.Port.MAC {
			return ErrMACInUse{Port: p.Port, OFPort: other.ofPort}
		}
	}
	zone, err := e.zones.Allocate(ctx, zoneOwner, key.String())
	if err != nil {
		return err
	}

	if err := e.install(ctx, p, t, zone); err != nil {
		if _, known := e.ports[key]; known {
			e.ports[key] = portState{ref: p.Port}
			return errors.Join(err, e.shut(ctx, p.Port, zone))
		}
		return errors.Join(err, e.remove(ctx, p.Port, zone))
	}
	e.ports[key] = portState{ref: p.Port, admitted: true}
	return nil
}

// Replace installs p in place of the port's current policy, without a gap
// for the traffic both allow. When it fails the port stays admitted with its
// deny flows only, and a later Replace can open it again.
func (e *Enforcer) Replace(ctx context.Context, p PortPolicy, t zoneflows.Terminal) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if s := e.ports[keyOf(p.Port)]; !s.admitted || s.ref != p.Port {
		return ErrPortNotAdmitted{Port: p.Port}
	}
	zone, err := e.zones.Allocate(ctx, zoneOwner, keyOf(p.Port).String())
	if err != nil {
		return err
	}
	if err := e.install(ctx, p, t, zone); err != nil {
		return errors.Join(err, e.shut(ctx, p.Port, zone))
	}
	return nil
}

// Close removes the port's flows down to the default deny. The port then
// opens through Admit only. A port this process never admitted gets its deny
// flows, and loses what an earlier process left. On an error the port may
// still pass traffic, and the caller must call Close again.
func (e *Enforcer) Close(ctx context.Context, port PortRef) error {
	if err := port.validate(); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	key := keyOf(port)
	if s, known := e.ports[key]; known && s.ref != port {
		return ErrPortNotAdmitted{Port: port}
	}
	zone, err := e.zones.Allocate(ctx, zoneOwner, key.String())
	if err != nil {
		return err
	}
	e.ports[key] = portState{ref: port}
	return e.shut(ctx, port, zone)
}

// cookieOwner returns the cookie of the port with conntrack zone zone,
// without a generation.
func cookieOwner(zone uint16) uint64 {
	return CookieOwner | uint64(zone)<<32
}

// install puts p's flows on the switch under a new generation, then removes
// the older ones. A flow of an older generation that could not be removed
// may allow what p does not, so that is a failure as well.
func (e *Enforcer) install(ctx context.Context, p PortPolicy, t zoneflows.Terminal, zone uint16) error {
	cookie, err := ovs.NewGenerationCookie(cookieOwner(zone))
	if err != nil {
		return err
	}
	flows, err := Compile(p, t, zone, fmt.Sprintf("0x%x", cookie))
	if err != nil {
		return err
	}
	if err := e.flows.InstallFlows(p.Port.Bridge, flows); err != nil {
		return ErrFlowInstall{Port: p.Port, Err: err}
	}
	if err := ovs.SweepStaleGenerations(ctx, e.sweeper, p.Port.Bridge, cookie); err != nil {
		return ErrFlowInstall{Port: p.Port, Err: err}
	}
	return nil
}

// shut leaves the port its deny flows only. The verdicts go first: every
// admitted connection passes one, so the port is shut, but for ARP and
// neighbour discovery, even when a later step fails. The deny flows are in
// place before anything else is removed.
func (e *Enforcer) shut(ctx context.Context, port PortRef, zone uint16) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	verdicts := fmt.Sprintf("table=%d,cookie=0x%x/0x%x", TableVerdict, cookieOwner(zone), ovs.OwnerCookieMask)
	return errors.Join(
		e.flows.DeleteFlow(port.Bridge, verdicts),
		e.install(ctx, PortPolicy{Port: port}, zoneflows.TerminalNormal, zone),
	)
}

// remove deletes every flow of the port and gives its zone back. The zone is
// kept while flows may be left under its cookie.
func (e *Enforcer) remove(ctx context.Context, port PortRef, zone uint16) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()

	if err := e.sweeper.DeleteFlowsByCookie(ctx, port.Bridge, cookieOwner(zone), ovs.OwnerCookieMask); err != nil {
		return err
	}
	return e.zones.Release(ctx, zoneOwner, keyOf(port).String())
}
