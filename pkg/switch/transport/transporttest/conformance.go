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

// Package transporttest holds the conformance suite of switch transports, and
// a switch behind an SSH server in the test's process.
//
// A transport's own test gives Conformance the transport and a switch that
// speaks it. A transport that fails the suite must not be registered.
package transporttest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/switch/transport"
)

// Answer is what a test switch says to one command.
type Answer struct {
	Stdout string
	Stderr string
	// Fails makes the command fail on the switch.
	Fails bool
}

// Observation is what a test switch saw.
type Observation struct {
	// Connections is the number of connections made to the switch.
	Connections int
	// Credentials is the number of times a client began to authenticate.
	Credentials int
	// Commands holds the commands in the order they arrived.
	Commands []string
	// Wire holds every byte that crossed the network in either direction.
	Wire []byte
}

// Switch is a switch in the test's process that speaks the transport under
// test. Its three targets name the same switch with the same valid
// credential, and differ in what the client knows of the switch beforehand.
type Switch interface {
	// Target is one the client can verify.
	Target() transport.Target
	// ImpostorTarget expects another switch to answer.
	ImpostorTarget() transport.Target
	// UnprovenTarget knows nothing by which to verify the switch.
	UnprovenTarget() transport.Target
	// Observe waits until every connection has ended and returns what the
	// switch saw.
	Observe() Observation
}

// Subject is a transport under test and the switches it is tried on.
type Subject struct {
	Transport transport.Transport
	// NewSwitch starts a switch that gives the answers by command. A
	// command with no answer succeeds and prints nothing.
	NewSwitch func(tb testing.TB, answers map[string]Answer) Switch
}

const (
	showCommand   = "show vlan brief"
	showOutput    = "10 storage active\n"
	badCommand    = "show nonsense"
	badOutput     = "% Invalid command"
	configCommand = "configure terminal"
)

// answers are the ones of every check's switch.
var answers = map[string]Answer{
	showCommand: {Stdout: showOutput},
	badCommand:  {Stderr: badOutput, Fails: true},
}

// check is one demand on a transport. It returns why the transport fails it.
type check struct {
	name string
	run  func(transport.Transport, Switch) error
}

var checks = []check{
	{"gives one result for each command in order", checkResults},
	{"sends nothing when there is no command", checkNoCommand},
	{"sends nothing once the context has ended", checkEndedContext},
	{"does not open once the context has ended", checkOpenEndedContext},
	{"runs nothing after it is closed", checkClose},
	{"sends no credential to an impostor", checkImpostor},
	{"sends no credential to a switch it cannot verify", checkUnproven},
	{"verifies the switch by its owner's pin", checkPinOwner},
	{"encrypts the connection", checkEncrypted},
}

// Conformance runs the suite.
func Conformance(t *testing.T, subject Subject) {
	t.Helper()
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			if err := c.run(subject.Transport, subject.NewSwitch(t, answers)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// execute opens a session, runs the commands and closes it.
func execute(tr transport.Transport, target transport.Target, commands ...string) ([]transport.Result, error) {
	ctx := context.Background()
	session, err := tr.Open(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	results, err := session.Execute(ctx, commands)
	return results, errors.Join(err, session.Close())
}

func checkResults(tr transport.Transport, sw Switch) error {
	commands := []string{configCommand, badCommand, showCommand}
	results, err := execute(tr, sw.Target(), commands...)
	if err != nil {
		return err
	}
	if len(results) != len(commands) {
		return fmt.Errorf("%d results for %d commands", len(results), len(commands))
	}
	for i, r := range results {
		want := answers[commands[i]]
		if r.Command != commands[i] {
			return fmt.Errorf("result %d is of %q, want %q", i, r.Command, commands[i])
		}
		if string(r.Stdout) != want.Stdout || string(r.Stderr) != want.Stderr {
			return fmt.Errorf("%q gave stdout %q and stderr %q, want %q and %q",
				r.Command, r.Stdout, r.Stderr, want.Stdout, want.Stderr)
		}
		if (r.Err != nil) != want.Fails {
			return fmt.Errorf("%q gave the error %v, want one: %t", r.Command, r.Err, want.Fails)
		}
	}
	if seen := sw.Observe().Commands; !slices.Equal(seen, commands) {
		return fmt.Errorf("the switch was sent %q, want %q", seen, commands)
	}
	return nil
}

func checkNoCommand(tr transport.Transport, sw Switch) error {
	results, err := execute(tr, sw.Target())
	if err != nil {
		return err
	}
	if len(results) != 0 {
		return fmt.Errorf("%d results for no command", len(results))
	}
	return wantNoCommand(sw.Observe())
}

func checkEndedContext(tr transport.Transport, sw Switch) error {
	session, err := tr.Open(context.Background(), sw.Target())
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results, execErr := session.Execute(ctx, []string{configCommand, showCommand})
	if err := session.Close(); err != nil {
		return fmt.Errorf("close: %w", err)
	}
	if !errors.Is(execErr, context.Canceled) {
		return fmt.Errorf("execute gave the error %v, want the context's", execErr)
	}
	if len(results) != 0 {
		return fmt.Errorf("%d results, want none", len(results))
	}
	return wantNoCommand(sw.Observe())
}

func checkOpenEndedContext(tr transport.Transport, sw Switch) error {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return wantRefused(ctx, tr, sw, sw.Target())
}

func checkClose(tr transport.Transport, sw Switch) error {
	ctx := context.Background()
	session, err := tr.Open(ctx, sw.Target())
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	for range 2 {
		if err := session.Close(); err != nil {
			return fmt.Errorf("close: %w", err)
		}
	}
	results, err := session.Execute(ctx, []string{showCommand})
	if err == nil && (len(results) != 1 || results[0].Err == nil) {
		return errors.New("a command succeeded on a closed session")
	}
	return wantNoCommand(sw.Observe())
}

func checkImpostor(tr transport.Transport, sw Switch) error {
	return wantRefused(context.Background(), tr, sw, sw.ImpostorTarget())
}

func checkUnproven(tr transport.Transport, sw Switch) error {
	return wantRefused(context.Background(), tr, sw, sw.UnprovenTarget())
}

func checkPinOwner(tr transport.Transport, sw Switch) error {
	target := sw.Target()
	target.PinOwner = "another-switch"
	return wantRefused(context.Background(), tr, sw, target)
}

func checkEncrypted(tr transport.Transport, sw Switch) error {
	if _, err := execute(tr, sw.Target(), showCommand); err != nil {
		return err
	}
	seen := sw.Observe()
	if !slices.Equal(seen.Commands, []string{showCommand}) || len(seen.Wire) == 0 {
		return fmt.Errorf("the switch saw %q in %d bytes, so nothing is shown", seen.Commands, len(seen.Wire))
	}
	for _, text := range []string{showCommand, showOutput} {
		if bytes.Contains(seen.Wire, []byte(text)) {
			return fmt.Errorf("%q crossed the network in the clear", text)
		}
	}
	return nil
}

// wantRefused opens the target and wants no session, no credential sent and
// no command sent.
func wantRefused(ctx context.Context, tr transport.Transport, sw Switch, target transport.Target) error {
	session, err := tr.Open(ctx, target)
	if err == nil {
		return errors.Join(errors.New("the session opened"), session.Close())
	}
	if session != nil {
		return errors.New("a session came with the error")
	}
	seen := sw.Observe()
	if seen.Credentials != 0 {
		return fmt.Errorf("the client began to authenticate %d times", seen.Credentials)
	}
	return wantNoCommand(seen)
}

func wantNoCommand(seen Observation) error {
	if len(seen.Commands) != 0 {
		return fmt.Errorf("the switch was sent %q, want nothing", seen.Commands)
	}
	return nil
}
