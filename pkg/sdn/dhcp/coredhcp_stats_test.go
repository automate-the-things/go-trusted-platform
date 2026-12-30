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

package dhcp

import (
	"testing"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/stretchr/testify/assert"
)

// TestRecordResponseStats_AllTypes verifies that recordResponseStats
// correctly increments counters for all supported response types.
func TestRecordResponseStats_AllTypes(t *testing.T) {
	s := &CoreDHCPServer{
		stats: NewStatsCollector(),
	}

	s.recordResponseStats(dhcpv4.MessageTypeOffer)
	s.recordResponseStats(dhcpv4.MessageTypeAck)
	s.recordResponseStats(dhcpv4.MessageTypeNak)

	stats := s.stats.Snapshot()
	assert.Equal(t, uint64(1), stats.OfferCount)
	assert.Equal(t, uint64(1), stats.AckCount)
	assert.Equal(t, uint64(1), stats.NakCount)
}

// TestRecordResponseStats_UnknownType verifies that unknown response types
// do not cause a panic or increment any counter.
func TestRecordResponseStats_UnknownType(t *testing.T) {
	s := &CoreDHCPServer{
		stats: NewStatsCollector(),
	}

	s.recordResponseStats(dhcpv4.MessageTypeDiscover)

	stats := s.stats.Snapshot()
	assert.Equal(t, uint64(0), stats.OfferCount)
	assert.Equal(t, uint64(0), stats.AckCount)
	assert.Equal(t, uint64(0), stats.NakCount)
}

// TestRecordMessageTypeStats_MultipleIncrements verifies counters accumulate.
func TestRecordMessageTypeStats_MultipleIncrements(t *testing.T) {
	s := &CoreDHCPServer{
		stats: NewStatsCollector(),
	}

	for i := 0; i < 5; i++ {
		s.recordMessageTypeStats(dhcpv4.MessageTypeDiscover)
	}
	for i := 0; i < 3; i++ {
		s.recordMessageTypeStats(dhcpv4.MessageTypeRequest)
	}

	stats := s.stats.Snapshot()
	assert.Equal(t, uint64(5), stats.DiscoverCount)
	assert.Equal(t, uint64(3), stats.RequestCount)
}
