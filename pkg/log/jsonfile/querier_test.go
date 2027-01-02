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

package jsonfile

import (
	"bytes"
	"log/slog"
	"testing"
)

func TestQuerier_DelegatesToHandlerDir(t *testing.T) {
	h, _ := newTestHandler(t, Options{Service: "qsvc"})
	q := NewQuerier(h)
	ch, cancel := q.Subscribe()
	defer cancel()

	slog.New(h).Info("via querier")

	select {
	case line := <-ch:
		if !bytes.Contains(line, []byte("via querier")) {
			t.Fatalf("subscriber line = %s", line)
		}
	default:
		t.Fatal("subscriber received nothing")
	}
	res, err := q.Query(Filter{Grep: "querier"})
	if err != nil || len(res.Entries) != 1 {
		t.Fatalf("Query = %v, %v; want one entry", res, err)
	}
	svcs, err := q.ListServices()
	if err != nil || len(svcs) != 1 || svcs[0] != "qsvc" {
		t.Fatalf("ListServices = %v, %v; want [qsvc]", svcs, err)
	}
}
