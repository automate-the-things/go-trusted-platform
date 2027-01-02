// Copyright (c) 2024 Jeremy Hahn
// Copyright (c) 2024 Automate The Things, LLC
//
// This file is part of go-trusted-platform.
//
// go-trusted-platform is dual-licensed under the GNU Affero General Public
// License v3.0 and a Commercial License. See LICENSE file in the root
// directory.

package commands

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRunInitOnlyMode_RequiresApp(t *testing.T) {
	err := runInitOnlyMode(context.Background(), nil, newTestLogger(), defaultBarrierGateConfig())
	assert.ErrorAs(t, err, &ErrBarrierGateRequiresApp{})
}
