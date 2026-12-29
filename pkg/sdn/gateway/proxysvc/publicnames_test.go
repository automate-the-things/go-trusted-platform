// Copyright (c) 2026 Automate The Things, LLC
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

package proxysvc

import (
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/proxy"
	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the audit record the gateway's proxy
// writes: its action, the type of its resource and the kind of event, which
// an operator's audit search asks for.
func TestPublicNames_MatchTheFile(t *testing.T) {
	event := toAuditEvent(proxy.AuditEvent{}, DefaultAuditService, "")
	if event.Resource == nil {
		t.Fatal("the audit event names no resource")
	}
	publicnames.MatchFile(t, publicnames.KindAudit, "gatewayd", []publicnames.Entry{{
		Name: event.Action,
		Type: "resource=" + event.Resource.Type + " event=" + fmt.Sprint(event.EventType),
	}})
}
