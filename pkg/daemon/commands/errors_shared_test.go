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

package commands

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/common"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/policy"
)

// TestMessageErrorIsTheSharedType checks that an error of the SDN policy
// package and one of this package match as the one type of pkg/common.
func TestMessageErrorIsTheSharedType(t *testing.T) {
	for name, err := range map[string]error{
		"commands": &MessageError{Msg: "refused"},
		"policy":   &policy.MessageError{Msg: "refused"},
	} {
		var shared *common.MessageError
		if !errors.As(err, &shared) || shared.Msg != "refused" {
			t.Errorf("%s: %T is not *common.MessageError", name, err)
		}
	}
	var wrapped *common.WrappedError
	cause := errors.New("cause")
	if err := error(&policy.WrappedError{Msg: "context", Err: cause}); !errors.As(err, &wrapped) || !errors.Is(err, cause) {
		t.Errorf("%T is not *common.WrappedError", err)
	}
}
