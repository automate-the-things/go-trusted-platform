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

package compute

import (
	"context"
	"time"
)

// StartStopper is the part of an orchestrator Reboot needs.
type StartStopper interface {
	Start(ctx context.Context, instanceID string) error
	Stop(ctx context.Context, instanceID string) error
}

// RebootTimes is how long each half of a reboot took. A half that failed
// counts up to its failure; one that did not run is zero.
type RebootTimes struct {
	Stop  time.Duration
	Start time.Duration
}

// Reboot restarts an instance by stopping it and starting it again. Every
// protocol surface reboots through it so they all behave the same. The
// returned error keeps the orchestrator's sentinel for errors.Is.
func Reboot(ctx context.Context, o StartStopper, instanceID string) error {
	_, err := RebootWithOptions(ctx, o, instanceID, StopOptions{})
	return err
}

// RebootWithOptions is Reboot with the stop half run under opts, so a forced
// reboot kills the instance instead of waiting for the guest to power down.
// It reports how long each half took, also when one of them failed.
//
// A caller that gives up during the stop half does not cut the guest's
// power-down short. Once the instance is stopped it is not started on the
// spent context, which would kill it again at once: it stays stopped, and the
// error says so and wraps the context's error.
func RebootWithOptions(ctx context.Context, o StartStopper, instanceID string, opts StopOptions) (RebootTimes, error) {
	var times RebootTimes

	began := time.Now()
	err := StopWithOptions(ctx, o, instanceID, opts)
	times.Stop = time.Since(began)
	if err != nil {
		return times, &WrappedError{Msg: "failed to stop instance for reboot", Err: err}
	}
	if err := ctx.Err(); err != nil {
		return times, &WrappedError{
			Msg: "the caller gave up during the reboot: the instance is stopped and was not started again",
			Err: err,
		}
	}

	began = time.Now()
	err = o.Start(ctx, instanceID)
	times.Start = time.Since(began)
	if err != nil {
		return times, &WrappedError{Msg: "failed to start instance for reboot", Err: err}
	}
	return times, nil
}
