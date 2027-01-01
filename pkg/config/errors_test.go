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

package config

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errTestCause = errors.New("spiffe-trust-domain is required")

// TestErrInvalidConfigKey_NamesFileAndKey proves the message carries both
// the file and the key, and that the cause stays matchable.
func TestErrInvalidConfigKey_NamesFileAndKey(t *testing.T) {
	err := error(&ErrInvalidConfigKey{
		File: "/etc/platform/config.yaml",
		Key:  "quicbaas.spiffe-trust-domain",
		Err:  errTestCause,
	})

	assert.Equal(t,
		`config file "/etc/platform/config.yaml": key quicbaas.spiffe-trust-domain: spiffe-trust-domain is required`,
		err.Error())
	assert.ErrorIs(t, err, errTestCause)

	var keyErr *ErrInvalidConfigKey
	require.ErrorAs(t, err, &keyErr)
	assert.Equal(t, "quicbaas.spiffe-trust-domain", keyErr.Key)
}

// TestErrInvalidConfigKey_NilCause covers a zero cause: Error must not
// panic and must still name the file and key.
func TestErrInvalidConfigKey_NilCause(t *testing.T) {
	err := &ErrInvalidConfigKey{File: "c.yaml", Key: "quicbaas.transport"}

	assert.Equal(t, `config file "c.yaml": key quicbaas.transport: invalid`, err.Error())
	assert.NoError(t, err.Unwrap())
}

// errCov964Cause is the sentinel cause the typed-error table wraps.
var errCov964Cause = errors.New("cov964 cause")

func TestCov964TypedErrorMessages(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		want      string
		wrapsCase bool
	}{
		{"WrappedError", &WrappedError{Msg: "config: op", Err: errCov964Cause}, "config: op: cov964 cause", true},
		{"ErrMergeUnmarshal", &ErrMergeUnmarshal{Cause: errCov964Cause}, "config: failed to unmarshal yaml: cov964 cause", true},
		{"ErrMergeMarshal", &ErrMergeMarshal{Cause: errCov964Cause}, "config: failed to marshal yaml: cov964 cause", true},
		{"ErrMergeReadFile", &ErrMergeReadFile{Path: "/x.yaml", Cause: errCov964Cause}, "config: failed to read file /x.yaml: cov964 cause", true},
		{"ErrDecodeYAML", ErrDecodeYAML{Cause: errCov964Cause}, "config: decode platform config: cov964 cause", true},
		{"ErrApplySectionFailed", ErrApplySectionFailed{Cause: errCov964Cause}, "config: apply section failed: cov964 cause", true},
		{"ErrReloadFailed", ErrReloadFailed{Cause: errCov964Cause}, "config: reload failed: cov964 cause", true},
		{"ErrSnapshotNotFound", ErrSnapshotNotFound{ID: "abc"}, "config: snapshot not found: abc", false},
		{"ErrInvalidSnapshotConfig", ErrInvalidSnapshotConfig{Field: "root", Reason: "cannot be empty"}, "config: invalid snapshot config: root: cannot be empty", false},
		{"ErrInvalidReportingInterval", ErrInvalidReportingInterval{Field: "interval", Reason: "must be positive"}, "config: attestation.reporting.interval: must be positive", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Fatalf("Error() = %q, want %q", got, tc.want)
			}
			if got := errors.Is(tc.err, errCov964Cause); got != tc.wrapsCase {
				t.Fatalf("errors.Is(cause) = %v, want %v", got, tc.wrapsCase)
			}
		})
	}
}

func TestCov964TypedErrorsAs(t *testing.T) {
	wrapped := &WrappedError{Msg: "outer", Err: ErrReloadFailed{Cause: errCov964Cause}}
	var reload ErrReloadFailed
	if !errors.As(wrapped, &reload) {
		t.Fatalf("errors.As(ErrReloadFailed) failed through WrappedError")
	}
	if !errors.Is(reload.Cause, errCov964Cause) {
		t.Fatalf("reload.Cause = %v, want the sentinel", reload.Cause)
	}
	var notFound ErrSnapshotNotFound
	if errors.As(wrapped, &notFound) {
		t.Fatalf("errors.As(ErrSnapshotNotFound) matched an unrelated chain")
	}
}
