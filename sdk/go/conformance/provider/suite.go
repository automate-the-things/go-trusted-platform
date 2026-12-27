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
)

// DefaultCheckTimeout is the time one check has on one transport.
const DefaultCheckTimeout = 30 * time.Second

// Node is the node under test as a check sees it, on one transport.
type Node struct {
	// Transport is the name of the transport the client uses.
	Transport string
}

// Target is one transport on which the suite asks the node.
type Target struct {
	// Transport names the transport in the report.
	Transport string

	// Open connects to the node. The suite calls it once per run.
	Open func(ctx context.Context) (*Node, error)

	// Close releases what Open made. It may be nil.
	Close func() error
}

// CheckFunc asks the node and returns nil when the check holds, an error made
// by Skip when it does not apply to this node, and any other error when it
// fails. It must end when its context ends, and must not change the node.
type CheckFunc func(ctx context.Context, node *Node) error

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
	} else if target.Close != nil {
		// The checks only read, so a close that fails loses nothing and says
		// nothing about the node's contract.
		defer func() { _ = target.Close() }()
	}
	for _, c := range s.checks {
		if err != nil {
			report.add(c, target.Transport, err)
			continue
		}
		report.add(c, target.Transport, s.bounded(ctx, func(ctx context.Context) error {
			return c.Run(ctx, node)
		}))
	}
}

// open opens the target within the time of one check.
func (s *Suite) open(ctx context.Context, target Target) (*Node, error) {
	if target.Open == nil {
		return nil, errNoOpen
	}
	opened := make(chan *Node, 1)
	err := s.bounded(ctx, func(ctx context.Context) error {
		node, err := target.Open(ctx)
		if err != nil {
			return err
		}
		if node == nil {
			return errNoNode
		}
		opened <- node
		return nil
	})
	if err != nil {
		return nil, err
	}
	return <-opened, nil
}

// bounded calls run and returns its error. A panic is an error, and so is a
// call that has not returned when its time is over: that call is left behind,
// because Go cannot end it.
func (s *Suite) bounded(ctx context.Context, run func(context.Context) error) error {
	limit := s.CheckTimeout
	if limit <= 0 {
		limit = DefaultCheckTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		defer func() {
			if cause := recover(); cause != nil {
				done <- fmt.Errorf("%w: %v", ErrCheckPanicked, cause)
			}
		}()
		done <- run(ctx)
	}()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w (%s)", ErrCheckTimeout, limit)
		}
		return ctx.Err()
	}
}
