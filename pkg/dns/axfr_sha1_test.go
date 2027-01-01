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

//go:build !fips

// The secondary of this test signs with HMAC-SHA1, which a FIPS build cannot
// compute. TestTransfer_SHA1Refused covers the refusal in both builds.

package dns

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
)

// TestTransfer_SHA1RefusedOverTCP: a request with a correct HMAC-SHA1 signature
// of the key's secret gets no zone data.
func TestTransfer_SHA1RefusedOverTCP(t *testing.T) {
	const keyName = "secondary1."
	addr := startTransferServer(t, useTransferConfig(t, TSIGKey{Name: keyName, Secret: transferSecret()}))
	reply := exchangeTransfer(t, addr, keyName, dns.HmacSHA1)
	assert.Equal(t, dns.RcodeRefused, reply.Rcode)
	assert.Empty(t, reply.Answer)
}
