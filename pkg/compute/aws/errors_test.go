//go:build awscompute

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

package aws

import (
	"errors"
	"testing"
)

func TestErrorTypes_MessagesAndUnwrap(t *testing.T) {
	cfgErr := &ConfigError{Msg: "region is required"}
	if got, want := cfgErr.Error(), "aws compute: invalid configuration: region is required"; got != want {
		t.Fatalf("ConfigError.Error() = %q, want %q", got, want)
	}

	apiErr := &APIError{Op: "RunInstances", Err: errFakeAPI{}}
	if got, want := apiErr.Error(), "aws compute: EC2 RunInstances failed: fake ec2 failure"; got != want {
		t.Fatalf("APIError.Error() = %q, want %q", got, want)
	}
	if !errors.Is(apiErr, errFakeAPI{}) {
		t.Fatal("APIError does not unwrap to its cause")
	}

	sc := &SentinelCauseError{Sentinel: ErrEndorsementKey, Cause: errFakeAPI{}}
	if got, want := sc.Error(), ErrEndorsementKey.Error()+": fake ec2 failure"; got != want {
		t.Fatalf("SentinelCauseError.Error() = %q, want %q", got, want)
	}
	if !errors.Is(sc, ErrEndorsementKey) || !errors.Is(sc, errFakeAPI{}) {
		t.Fatal("SentinelCauseError does not unwrap to both sentinel and cause")
	}
}
