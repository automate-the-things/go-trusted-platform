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

//go:build codec_msgpack

package quic

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/quicwire"
)

func TestIsContainerSubOpcode_InPackage(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		op   byte
		want bool
	}{
		{name: "create", op: quicwire.OpContainerCreate, want: true},
		{name: "attest", op: quicwire.OpContainerAttest, want: true},
		{name: "exec", op: quicwire.OpContainerExec, want: true},
		{name: "metrics", op: quicwire.OpContainerMetrics, want: true},
		{name: "vm restart is not a container op", op: quicwire.OpVMRestart, want: false},
		{name: "vm metrics is not a container op", op: quicwire.OpVMMetrics, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, IsContainerSubOpcode(tt.op))
		})
	}
}
