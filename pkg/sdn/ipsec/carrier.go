// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package ipsec

import (
	"context"
	"errors"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Carrier is the encapsulation of a relay tunnel, by the name the tunnel's
// type has in the configuration.
type Carrier string

// The carriers a relay tunnel may have.
const (
	CarrierGRE  Carrier = "gre"
	CarrierGRE6 Carrier = "gre6"
	CarrierIPIP Carrier = "ipip"
)

// protocol is the IP protocol number the carrier's packets have, or false
// for a carrier there is none of.
func (c Carrier) protocol() (uint8, bool) {
	switch c {
	case CarrierGRE, CarrierGRE6:
		return unix.IPPROTO_GRE, true
	case CarrierIPIP:
		return unix.IPPROTO_IPIP, true
	default:
		return 0, false
	}
}

// carrierBlock installs and removes the block policies of single carriers:
// kernel policies that block the carrier's protocol between its two
// endpoints, in both directions. Like the overlay's floor they stand below
// every policy charon installs, so the carrier passes only inside an SA,
// and is blocked while charon is not there. Everything else between the
// two addresses, IKE and ESP included, is not theirs.
type carrierBlock struct {
	handle xfrmHandle
}

// install writes the two policies of carrier c between pair. Each one
// replaces a policy with the same selector, so install is idempotent.
func (b *carrierBlock) install(ctx context.Context, pair endpointPair, c Carrier) error {
	policies, err := carrierPolicies(pair, c)
	if err != nil {
		return &OpError{Op: "xfrm install", Err: err}
	}
	for _, p := range policies {
		if err := ctx.Err(); err != nil {
			return &OpError{Op: "xfrm install", Err: err}
		}
		if err := b.handle.XfrmPolicyUpdate(p); err != nil {
			return &OpError{Op: "xfrm install", Err: err}
		}
	}
	return nil
}

// remove deletes the two policies of carrier c between pair. A policy that
// is already gone is not an error, and a failure on one does not keep the
// other.
func (b *carrierBlock) remove(ctx context.Context, pair endpointPair, c Carrier) error {
	if err := ctx.Err(); err != nil {
		return &OpError{Op: "xfrm remove", Err: err}
	}
	policies, err := carrierPolicies(pair, c)
	if err != nil {
		return &OpError{Op: "xfrm remove", Err: err}
	}
	var errs []error
	for _, p := range policies {
		if err := b.handle.XfrmPolicyDel(p); err != nil && !errors.Is(err, unix.ENOENT) {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		return &OpError{Op: "xfrm remove", Err: errors.Join(errs...)}
	}
	return nil
}

// carrierPolicies is the pair of block policies of carrier c, out and in.
func carrierPolicies(pair endpointPair, c Carrier) ([]*netlink.XfrmPolicy, error) {
	proto, ok := c.protocol()
	if !ok {
		return nil, ErrUnknownCarrier
	}
	local, remote := hostNet(pair.local), hostNet(pair.remote)
	return []*netlink.XfrmPolicy{
		{Src: local, Dst: remote, Dir: netlink.XFRM_DIR_OUT, Proto: netlink.Proto(proto),
			Priority: blockPriority, Action: netlink.XFRM_POLICY_BLOCK},
		{Src: remote, Dst: local, Dir: netlink.XFRM_DIR_IN, Proto: netlink.Proto(proto),
			Priority: blockPriority, Action: netlink.XFRM_POLICY_BLOCK},
	}, nil
}

// hostNet is the selector address that matches a alone.
func hostNet(a netip.Addr) *net.IPNet {
	return &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(a.BitLen(), a.BitLen())}
}
