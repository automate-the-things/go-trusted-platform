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

// Package metering meters traffic per tenant at the platform's metering
// points (SPEC row tenant-traffic-metering): the gateway's listeners that
// name a tenant and each node's unit ports. A metering point wraps its
// net.Listener with Meter.Listener, naming the one tenant whose traffic it
// carries; every accepted connection is then counted (bytes by direction,
// connections opened and active) in that tenant's counters only. The
// counters are read as the sdk/go metering.TrafficCounters type.
package metering

import (
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	sdkmetering "github.com/jeremyhahn/go-trusted-platform/sdk/go/services/metering"
)

var (
	// ErrTenantRequired is returned when a metering point or a counter read
	// names no tenant.
	ErrTenantRequired = errors.New("metering: tenant ID is required")
	// ErrInvalidPoint is returned for a metering point with an unknown kind
	// or no ID.
	ErrInvalidPoint = errors.New("metering: invalid metering point")
)

type key struct {
	tenant string
	point  sdkmetering.Point
}

// counters are one tenant's counters at one point.
type counters struct {
	in, out, opened atomic.Uint64
	active          atomic.Int64
}

// Meter holds per-tenant traffic counters. The zero value is not usable;
// call New. A Meter is safe for concurrent use.
type Meter struct {
	startID string
	mu      sync.RWMutex
	entries map[key]*counters
}

// New returns an empty Meter with a new random start ID.
func New() *Meter {
	return &Meter{startID: rand.Text(), entries: make(map[key]*counters)}
}

func validTenant(tenantID string) error {
	if strings.TrimSpace(tenantID) == "" || tenantID != strings.TrimSpace(tenantID) {
		return fmt.Errorf("%w: %q", ErrTenantRequired, tenantID)
	}
	return nil
}

func validPoint(p sdkmetering.Point) error {
	switch p.Kind {
	case sdkmetering.PointGateway, sdkmetering.PointUnitPort:
	default:
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidPoint, p.Kind)
	}
	if strings.TrimSpace(p.ID) == "" {
		return fmt.Errorf("%w: %s point has no ID", ErrInvalidPoint, p.Kind)
	}
	return nil
}

// entry returns the counters of tenantID at point, creating them.
func (m *Meter) entry(tenantID string, point sdkmetering.Point) (*counters, error) {
	if err := validTenant(tenantID); err != nil {
		return nil, err
	}
	if err := validPoint(point); err != nil {
		return nil, err
	}
	k := key{tenant: tenantID, point: point}
	m.mu.RLock()
	c, ok := m.entries[k]
	m.mu.RUnlock()
	if ok {
		return c, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok = m.entries[k]; !ok {
		c = &counters{}
		m.entries[k] = c
	}
	return c, nil
}

// Listener wraps ln so that every connection it accepts is charged to
// tenantID at point. It refuses an empty tenant or an invalid point, so a
// metering point never counts traffic it cannot charge to a tenant.
func (m *Meter) Listener(ln net.Listener, tenantID string, point sdkmetering.Point) (net.Listener, error) {
	if ln == nil {
		return nil, fmt.Errorf("metering: listener for tenant %q at %s %q is nil", tenantID, point.Kind, point.ID)
	}
	c, err := m.entry(tenantID, point)
	if err != nil {
		return nil, err
	}
	return &listener{Listener: ln, c: c}, nil
}

// Conn wraps one connection so that its traffic is charged to tenantID at
// point; it counts the connection as opened.
func (m *Meter) Conn(conn net.Conn, tenantID string, point sdkmetering.Point) (net.Conn, error) {
	if conn == nil {
		return nil, fmt.Errorf("metering: connection for tenant %q at %s %q is nil", tenantID, point.Kind, point.ID)
	}
	c, err := m.entry(tenantID, point)
	if err != nil {
		return nil, err
	}
	return newConn(conn, c), nil
}

// Counters returns tenantID's counters at every metering point that has
// carried its traffic, ordered by point. Another tenant's counters are
// never returned. It refuses an empty tenant.
func (m *Meter) Counters(tenantID string) ([]sdkmetering.TrafficCounters, error) {
	if err := validTenant(tenantID); err != nil {
		return nil, err
	}
	return m.collect(func(tenant string) bool { return tenant == tenantID }), nil
}

// AllCounters returns the meter's start ID and every tenant's counters,
// ordered by tenant and point. The counters start at zero with the meter, so
// a reader that sees a new start ID knows that they were reset.
func (m *Meter) AllCounters() (startID string, all []sdkmetering.TrafficCounters) {
	return m.startID, m.collect(func(string) bool { return true })
}

// collect reads the counters of the tenants include admits, ordered by
// tenant and point.
func (m *Meter) collect(include func(tenant string) bool) []sdkmetering.TrafficCounters {
	m.mu.RLock()
	out := make([]sdkmetering.TrafficCounters, 0)
	for k, c := range m.entries {
		if !include(k.tenant) {
			continue
		}
		active := c.active.Load()
		if active < 0 {
			active = 0
		}
		out = append(out, sdkmetering.TrafficCounters{
			TenantID:          k.tenant,
			Point:             k.point,
			BytesIn:           c.in.Load(),
			BytesOut:          c.out.Load(),
			ConnectionsOpened: c.opened.Load(),
			ConnectionsActive: uint64(active),
		})
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		a, b := out[i].Point, out[j].Point
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Node != b.Node {
			return a.Node < b.Node
		}
		return a.ID < b.ID
	})
	return out
}

type listener struct {
	net.Listener
	c *counters
}

func (l *listener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return newConn(conn, l.c), nil
}

type conn struct {
	net.Conn
	c         *counters
	closeOnce sync.Once
}

func newConn(nc net.Conn, c *counters) *conn {
	c.opened.Add(1)
	c.active.Add(1)
	return &conn{Conn: nc, c: c}
}

func (c *conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.c.in.Add(uint64(n))
	}
	return n, err
}

func (c *conn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.c.out.Add(uint64(n))
	}
	return n, err
}

// Close closes the connection and counts it closed once, however often
// Close is called.
func (c *conn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() { c.c.active.Add(-1) })
	return err
}
