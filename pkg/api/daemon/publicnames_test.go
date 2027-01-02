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

package daemon

import (
	"fmt"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the audit records of a console session:
// their actions, the type of their resource and the kind of event, which an
// operator's audit search asks for.
func TestPublicNames_MatchTheFile(t *testing.T) {
	audit := &consoleAuditLog{}
	session := &consoleSession{
		stream: &consoleStreamStub{ctx: t.Context()},
		audit:  audit,
		logger: slog.New(slog.DiscardHandler),
		event:  consoleAuditEvent(t.Context(), consoleProfile),
	}
	if err := session.recordOpen(consoleAddress); err != nil {
		t.Fatal(err)
	}
	if err := session.recordClose(consoleEndedByCaller, nil); err != nil {
		t.Fatal(err)
	}
	var entries []publicnames.Entry
	for _, event := range audit.records() {
		entries = append(entries, publicnames.Entry{
			Name: event.Action,
			Type: "resource=" + event.Resource.Type + " event=" + fmt.Sprint(event.EventType),
		})
	}
	publicnames.MatchFile(t, publicnames.KindAudit, "platformd", entries)
}
