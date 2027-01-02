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

package installer

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/installer/alpine"
)

// TestAlpineErrorsMatchTheInstallerTypes checks that an error of the Alpine
// installer matches the error types of this package, so a caller of the
// installer needs one errors.As for both.
func TestAlpineErrorsMatchTheInstallerTypes(t *testing.T) {
	cause := errors.New("cause")

	var message *MessageError
	if err := error(&alpine.MessageError{Msg: "refused"}); !errors.As(err, &message) {
		t.Errorf("%T is not *installer.MessageError", err)
	}
	var wrapped *WrappedError
	if err := error(&alpine.WrappedError{Msg: "context", Err: cause}); !errors.As(err, &wrapped) || !errors.Is(err, cause) {
		t.Errorf("%T is not *installer.WrappedError", err)
	}
	var command *CommandOutputError
	if err := error(&alpine.CommandOutputError{Msg: "mkfs", Err: cause, Detail: ": output"}); !errors.As(err, &command) || !errors.Is(err, cause) {
		t.Errorf("%T is not *installer.CommandOutputError", err)
	}
}
