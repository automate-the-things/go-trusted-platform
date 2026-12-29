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

// Package provider checks that a running node keeps the public contract of the
// platform, on each transport it is asked on.
//
// A suite is a list of checks. NewSuite returns an empty one, and a project
// that builds on the platform adds its own checks with Suite.Add next to, or
// in place of, the platform's.
//
// A check only reads: a suite can run against a node in production.
package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
)

// DefaultCheckTimeout is the time one check has on one transport.
const DefaultCheckTimeout = 30 * time.Second

// Node is the node under test as a check sees it, on one transport.
type Node struct {
	// Transport is the name of the transport the client uses.
	Transport string

	// Client is the SDK client on that transport. The suite closes it when the
	// last check has run.
	Client platform.Client
}

// Target is one transport on which the suite asks the node.
type Target struct {
	// Transport names the transport in the report.
	Transport string

	// Open connects to the node. The suite calls it once per run, with a
	// context that ends when the time of one check is over. The suite closes
	// the client of a node that Open returns later than that.
	Open func(ctx context.Context) (*Node, error)
}

// SDKTarget returns the target that connects with the SDK over one protocol.
// The caller imports the SDK's package of that transport, which registers it.
func SDKTarget(protocol platform.Protocol, opts ...platform.Option) Target {
	return Target{
		Transport: protocol.String(),
		Open: func(ctx context.Context) (*Node, error) {
			client, err := platform.NewClient(ctx, append(opts[:len(opts):len(opts)], platform.WithOnlyProtocol(protocol))...)
			if err != nil {
				return nil, err
			}
			return &Node{Transport: protocol.String(), Client: client}, nil
		},
	}
}

// CheckFunc asks the node. It returns a nil error when the check holds, an
// error made by Skip when it does not apply to this node, and any other error
// when it fails. The string is what the report says about a check that holds;
// it may be empty. The function must end when its context ends, and must not
// change the node.
type CheckFunc func(ctx context.Context, node *Node) (string, error)

// Check is one statement about a node.
type Check struct {
	// Name identifies the check in a report. It is unique in a suite.
	Name string

	// Description says in one line what holds when the check passes.
	Description string

	// Run asks the node.
	Run CheckFunc
}

// Suite is an ordered list of checks.
type Suite struct {
	// CheckTimeout is the time one check has on one transport. Zero means
	// DefaultCheckTimeout.
	CheckTimeout time.Duration

	checks []Check
}

// NewSuite returns a suite without checks.
func NewSuite() *Suite {
	return &Suite{CheckTimeout: DefaultCheckTimeout}
}

// Add appends checks to the suite. A check without a name, a description or a
// function, or with a name the suite already has, is refused with
// ErrInvalidCheck, and then none of the checks is added.
func (s *Suite) Add(checks ...Check) error {
	names := make(map[string]struct{}, len(s.checks)+len(checks))
	for _, c := range s.checks {
		names[c.Name] = struct{}{}
	}
	for _, c := range checks {
		switch {
		case c.Name == "":
			return fmt.Errorf("%w: it has no name", ErrInvalidCheck)
		case c.Description == "":
			return fmt.Errorf("%w: %q has no description", ErrInvalidCheck, c.Name)
		case c.Run == nil:
			return fmt.Errorf("%w: %q has no function", ErrInvalidCheck, c.Name)
		}
		if _, taken := names[c.Name]; taken {
			return fmt.Errorf("%w: the suite already has %q", ErrInvalidCheck, c.Name)
		}
		names[c.Name] = struct{}{}
	}
	s.checks = append(s.checks, checks...)
	return nil
}

// Run runs every check on every target, in order, and reports each result. A
// check that fails, panics or runs past its time does not stop the others. On
// a target that cannot be opened every check fails.
func (s *Suite) Run(ctx context.Context, targets ...Target) *Report {
	report := newReport()
	for _, target := range targets {
		s.runTarget(ctx, target, report)
	}
	return report
}

// runTarget runs every check on one target.
func (s *Suite) runTarget(ctx context.Context, target Target, report *Report) {
	node, err := s.open(ctx, target)
	if err != nil {
		err = fmt.Errorf("%w: %w", ErrUnreachable, err)
	} else {
		defer closeNode(node)
	}
	for _, c := range s.checks {
		if err != nil {
			report.add(c, target.Transport, "", err)
			continue
		}
		note, checkErr := bounded(ctx, s.limit(), func(ctx context.Context) (string, error) {
			return c.Run(ctx, node)
		}, nil)
		report.add(c, target.Transport, note, checkErr)
	}
}

// closeNode closes the client of a node that the suite opened, if it has one.
func closeNode(node *Node) {
	if node == nil || node.Client == nil {
		return
	}
	// The checks only read, so a close that fails loses nothing and says
	// nothing about the node's contract.
	_ = node.Client.Close()
}

// open opens the target within the time of one check. A node that opens later
// is closed when it does.
func (s *Suite) open(ctx context.Context, target Target) (*Node, error) {
	if target.Open == nil {
		return nil, errNoOpen
	}
	node, err := bounded(ctx, s.limit(), target.Open, closeNode)
	if err != nil {
		return nil, err
	}
	if node == nil {
		return nil, errNoNode
	}
	return node, nil
}

// limit returns the time of one check.
func (s *Suite) limit() time.Duration {
	if s.CheckTimeout <= 0 {
		return DefaultCheckTimeout
	}
	return s.CheckTimeout
}

// bounded calls run and returns its result. A panic is an error, and so is a
// call that has not returned when its time is over: that call is left behind,
// because Go cannot end it. late, if it is not nil, gets the value that such a
// call returns in the end.
func bounded[T any](ctx context.Context, limit time.Duration, run func(context.Context) (T, error), late func(T)) (T, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if cause := recover(); cause != nil {
				done <- outcome{err: fmt.Errorf("%w: %v", ErrCheckPanicked, cause)}
			}
		}()
		value, err := run(ctx)
		done <- outcome{value: value, err: err}
	}()

	var none T
	select {
	case got := <-done:
		return got.value, got.err
	case <-ctx.Done():
		if late != nil {
			go func() {
				if got := <-done; got.err == nil {
					late(got.value)
				}
			}()
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return none, fmt.Errorf("%w (%s)", ErrCheckTimeout, limit)
		}
		return none, ctx.Err()
	}
}
