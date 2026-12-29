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

package response

import (
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/testutil/publicnames"
)

// TestPublicNames_MatchTheFile holds the error codes: the reason and the
// domain of every google.rpc.ErrorInfo the platform builds, which a client
// compares with. It reads them where the production code builds one, so a
// new reason cannot be left out.
func TestPublicNames_MatchTheFile(t *testing.T) {
	constants := map[string]string{
		"response.ReasonServiceNotConfigured":  ReasonServiceNotConfigured,
		"response.ReasonBGPSpeakerStopped":     ReasonBGPSpeakerStopped,
		"response.ReasonBGPRoutingUnreachable": ReasonBGPRoutingUnreachable,
		"response.ErrorInfoDomain":             ErrorInfoDomain,
	}
	literals, err := publicnames.Literals("google.golang.org/genproto/googleapis/rpc/errdetails", "ErrorInfo")
	if err != nil {
		t.Fatal(err)
	}
	value := func(l publicnames.Literal, field string) string {
		expr := l.Fields[field]
		if v, ok := constants[expr]; ok {
			return v
		}
		if v, err := strconv.Unquote(expr); err == nil {
			return v
		}
		t.Errorf("%s: the %s of the ErrorInfo is %q, which this test cannot read; "+
			"use a constant of pkg/webservice/v1/response and add it to this test", l.Pos, field, expr)
		return ""
	}
	domains := map[string]string{}
	var entries []publicnames.Entry
	for _, l := range literals {
		reason, domain := value(l, "Reason"), value(l, "Domain")
		if reason == "" || domain == "" {
			continue
		}
		if before, ok := domains[reason]; ok {
			if before != domain {
				t.Errorf("%s: reason %s has the domain %s here and %s elsewhere", l.Pos, reason, domain, before)
			}
			continue
		}
		domains[reason] = domain
		entries = append(entries, publicnames.Entry{Name: reason, Type: domain})
	}
	if t.Failed() {
		return
	}
	publicnames.MatchFile(t, publicnames.KindErrorCodes, "platform", entries)
}
