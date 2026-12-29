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

package provider

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	platform "github.com/jeremyhahn/go-trusted-platform/sdk/go"
)

// reachable returns a target whose node opens without a network.
func reachable(transport string) Target {
	return Target{
		Transport: transport,
		Open: func(context.Context) (*Node, error) {
			return &Node{Transport: transport}, nil
		},
	}
}

// check returns a check with the given name and function.
func check(name string, run func(context.Context, *Node) (string, error)) Check {
	return Check{Name: name, Description: name + " holds", Run: run}
}

func passes(context.Context, *Node) (string, error) { return "", nil }

// newSuite returns a suite of the given checks and fails the test when one of
// them is refused.
func newSuite(t *testing.T, checks ...Check) *Suite {
	t.Helper()
	suite := NewSuite()
	if err := suite.Add(checks...); err != nil {
		t.Fatalf("Add: %v", err)
	}
	return suite
}

// only returns the single result of the named check.
func only(t *testing.T, report *Report, name string) Result {
	t.Helper()
	var found []Result
	for _, result := range report.Results {
		if result.Check == name {
			found = append(found, result)
		}
	}
	if len(found) != 1 {
		t.Fatalf("results of %q = %d, want 1: %+v", name, len(found), report.Results)
	}
	return found[0]
}

func TestSuite_AddedCheckRuns(t *testing.T) {
	suite := newSuite(t, check("first", passes))

	var ran []string
	err := suite.Add(check("added", func(_ context.Context, node *Node) (string, error) {
		ran = append(ran, node.Transport)
		return "", nil
	}))
	if err != nil {
		t.Fatalf("Add: %v", err)
	}

	report := suite.Run(context.Background(), reachable("grpc"), reachable("rest"))

	if got := strings.Join(ran, ","); got != "grpc,rest" {
		t.Errorf("added check ran on %q, want it on each transport", got)
	}
	if !report.Passed {
		t.Errorf("report.Passed = false, want true: %+v", report.Results)
	}
	if len(report.Results) != 4 {
		t.Errorf("results = %d, want 2 checks on 2 transports", len(report.Results))
	}
}

func TestSuite_FailedCheckNamesItsReason(t *testing.T) {
	report := newSuite(t,
		check("broken", func(context.Context, *Node) (string, error) {
			return "", errors.New("the disk is full")
		}),
		check("after", passes),
	).Run(context.Background(), reachable("grpc"))

	if report.Passed {
		t.Error("report.Passed = true with a failed check")
	}
	broken := only(t, report, "broken")
	if broken.Status != StatusFailed {
		t.Errorf("status = %q, want %q", broken.Status, StatusFailed)
	}
	if !strings.Contains(broken.Reason, "the disk is full") {
		t.Errorf("reason = %q, want the check's own reason", broken.Reason)
	}
	if after := only(t, report, "after"); after.Status != StatusPassed {
		t.Errorf("the check after a failed one = %q, want %q", after.Status, StatusPassed)
	}
}

func TestSuite_UnreachableNodeIsAFailure(t *testing.T) {
	ran := false
	report := newSuite(t, check("asks", func(context.Context, *Node) (string, error) {
		ran = true
		return "", nil
	})).Run(context.Background(), Target{
		Transport: "quic",
		Open: func(context.Context) (*Node, error) {
			return nil, errors.New("connection refused")
		},
	})

	if ran {
		t.Error("a check ran on a node that could not be reached")
	}
	if report.Passed {
		t.Error("report.Passed = true for a node that could not be reached")
	}
	if report.Skipped != 0 {
		t.Errorf("skipped = %d, want 0: an unreachable node is a failure", report.Skipped)
	}
	result := only(t, report, "asks")
	if result.Status != StatusFailed || result.Transport != "quic" {
		t.Errorf("result = %+v, want a failure on quic", result)
	}
	if !strings.Contains(result.Reason, ErrUnreachable.Error()) ||
		!strings.Contains(result.Reason, "connection refused") {
		t.Errorf("reason = %q, want that the node was not reached and why", result.Reason)
	}
}

func TestSuite_SkippedCheckIsNotAPass(t *testing.T) {
	skips := check("skips", func(context.Context, *Node) (string, error) {
		return "", Skip("the node has no such hardware")
	})

	alone := newSuite(t, skips).Run(context.Background(), reachable("grpc"))
	if alone.Passed {
		t.Error("report.Passed = true when every check was skipped")
	}
	if alone.PassedChecks != 0 || alone.Skipped != 1 || alone.Failed != 0 {
		t.Errorf("counts = %d passed, %d failed, %d skipped, want 0, 0, 1",
			alone.PassedChecks, alone.Failed, alone.Skipped)
	}
	result := only(t, alone, "skips")
	if result.Status != StatusSkipped || result.Reason != "the node has no such hardware" {
		t.Errorf("result = %+v, want a skip with its reason", result)
	}

	mixed := newSuite(t, skips, check("holds", passes)).Run(context.Background(), reachable("grpc"))
	if !mixed.Passed || mixed.PassedChecks != 1 || mixed.Skipped != 1 {
		t.Errorf("report = %+v, want a pass of one check with one skipped", mixed)
	}
}

func TestSuite_ReportWithNoCheckIsNotAPass(t *testing.T) {
	if report := NewSuite().Run(context.Background(), reachable("grpc")); report.Passed {
		t.Error("report.Passed = true for a suite with no check")
	}
	if report := newSuite(t, check("holds", passes)).Run(context.Background()); report.Passed {
		t.Error("report.Passed = true for a run with no transport")
	}
}

func TestSuite_PanicIsAFailedCheck(t *testing.T) {
	report := newSuite(t,
		check("panics", func(context.Context, *Node) (string, error) { panic("no such index") }),
		check("after", passes),
	).Run(context.Background(), reachable("grpc"))

	panicked := only(t, report, "panics")
	if panicked.Status != StatusFailed || !strings.Contains(panicked.Reason, "no such index") {
		t.Errorf("result = %+v, want a failure that names the panic", panicked)
	}
	if after := only(t, report, "after"); after.Status != StatusPassed {
		t.Errorf("the check after a panic = %q, want %q", after.Status, StatusPassed)
	}
}

func TestSuite_CheckPastItsTimeIsAFailedCheck(t *testing.T) {
	release := make(chan struct{})
	defer close(release)

	suite := newSuite(t,
		// This one does not look at its context, so the suite has to leave it.
		check("hangs", func(context.Context, *Node) (string, error) {
			<-release
			return "", nil
		}),
		check("after", passes),
	)
	suite.CheckTimeout = 50 * time.Millisecond
	report := suite.Run(context.Background(), reachable("grpc"))

	hung := only(t, report, "hangs")
	if hung.Status != StatusFailed || !strings.Contains(hung.Reason, ErrCheckTimeout.Error()) {
		t.Errorf("result = %+v, want a failure that names the time limit", hung)
	}
	if after := only(t, report, "after"); after.Status != StatusPassed {
		t.Errorf("the check after a hung one = %q, want %q", after.Status, StatusPassed)
	}
}

// closeCounter is a client that counts how often it is closed.
type closeCounter struct {
	platform.Client
	closed chan struct{}
}

func (c *closeCounter) Close() error {
	c.closed <- struct{}{}
	return nil
}

// A client that opens when its time is over has no other owner than the suite.
func TestSuite_ClosesAClientThatOpensTooLate(t *testing.T) {
	client := &closeCounter{closed: make(chan struct{}, 2)}
	release := make(chan struct{})
	suite := newSuite(t, check("asks", passes))
	suite.CheckTimeout = 20 * time.Millisecond
	report := suite.Run(context.Background(), Target{
		Transport: "grpc",
		Open: func(ctx context.Context) (*Node, error) {
			if _, ok := ctx.Deadline(); !ok {
				t.Error("Open got a context without a deadline")
			}
			<-release
			return &Node{Transport: "grpc", Client: client}, nil
		},
	})
	if got := only(t, report, "asks"); got.Status != StatusFailed || !strings.Contains(got.Reason, ErrCheckTimeout.Error()) {
		t.Errorf("result = %+v, want a failure that names the time limit", got)
	}
	if len(client.closed) != 0 {
		t.Error("the client was closed before it opened")
	}
	close(release)
	select {
	case <-client.closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the late client was not closed")
	}
	select {
	case <-client.closed:
		t.Error("the late client was closed twice")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestSuite_ClosesTheClientOnceAfterTheLastCheck(t *testing.T) {
	client := &closeCounter{closed: make(chan struct{}, 2)}
	open := func(context.Context, *Node) (string, error) {
		if len(client.closed) != 0 {
			return "", errors.New("the client is closed")
		}
		return "", nil
	}
	report := newSuite(t, check("first", open), check("last", open)).Run(context.Background(), Target{
		Transport: "grpc",
		Open: func(context.Context) (*Node, error) {
			return &Node{Transport: "grpc", Client: client}, nil
		},
	})
	if !report.Passed || len(client.closed) != 1 {
		t.Errorf("closed %d times, want 1: %+v", len(client.closed), report.Results)
	}
}

func TestSuite_AddRefusesWhatCannotBeReported(t *testing.T) {
	for name, bad := range map[string]Check{
		"no name":        check("", passes),
		"no description": {Name: "x", Run: passes},
		"no function":    {Name: "x", Description: "x holds"},
		"a name twice":   check("taken", passes),
	} {
		t.Run(name, func(t *testing.T) {
			err := newSuite(t, check("taken", passes)).Add(bad)
			if !errors.Is(err, ErrInvalidCheck) {
				t.Errorf("Add = %v, want ErrInvalidCheck", err)
			}
		})
	}
}

func TestReport_JSONFieldNames(t *testing.T) {
	report := newSuite(t, check("broken", func(context.Context, *Node) (string, error) {
		return "", errors.New("why")
	})).Run(context.Background(), reachable("grpc"))

	got, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	const want = `{"passed":false,"passed_checks":0,"failed_checks":1,"skipped_checks":0,` +
		`"results":[{"check":"broken","description":"broken holds","transport":"grpc",` +
		`"status":"failed","reason":"why"}]}`
	if string(got) != want {
		t.Errorf("JSON =\n%s\nwant\n%s", got, want)
	}
}
