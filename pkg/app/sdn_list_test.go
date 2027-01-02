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

package app

import (
	"context"
	"fmt"
	"strconv"
	"testing"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// maxIPAMListCalls ends a test whose caller keeps asking for pages.
const maxIPAMListCalls = 10

// pagingKVClient lists records 1 to total. With joined set it ignores the
// page token and answers every record with the first page's token, as the
// in-process transport does over a server that sends all pages; otherwise it
// answers one page at a time.
type pagingKVClient struct {
	quicbaassdk.KVClient
	total  int
	joined bool
	calls  int
}

func (k *pagingKVClient) List(_ context.Context, req *service.ListRequest) (*service.ListResponse, error) {
	k.calls++
	if k.calls > maxIPAMListCalls {
		return nil, fmt.Errorf("list called more than %d times", maxIPAMListCalls)
	}
	start := 0
	if req.PageToken != "" && !k.joined {
		n, err := strconv.Atoi(req.PageToken)
		if err != nil {
			return nil, err
		}
		start = n
	}
	end := min(start+int(req.PageSize), k.total)
	resp := &service.ListResponse{}
	if end < k.total {
		resp.NextPageToken = strconv.Itoa(end)
	}
	if k.joined {
		end = k.total
	}
	for id := start + 1; id <= end; id++ {
		resp.Entities = append(resp.Entities, &service.Entity{ID: uint64(id), EntityType: req.EntityType})
	}
	return resp, nil
}

// TestSDKIPAMClient_List_FollowsTokenToTheEnd: a caller that follows the
// page token until it is empty gets every record once from both kinds of
// server.
func TestSDKIPAMClient_List_FollowsTokenToTheEnd(t *testing.T) {
	tests := []struct {
		name  string
		kv    pagingKVClient
		calls int
	}{
		{"joined pages, 101 records", pagingKVClient{total: 101, joined: true}, 1},
		{"joined pages, 250 records", pagingKVClient{total: 250, joined: true}, 1},
		{"real pages, 250 records", pagingKVClient{total: 250}, 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kv := tt.kv
			c := &sdkIPAMClient{sdk: &kvOnlyClient{kv: &kv}}
			seen := map[uint64]int{}
			token := ""
			for {
				entities, next, err := c.List(context.Background(), "ipam", 100, token)
				require.NoError(t, err)
				for _, e := range entities {
					seen[e.ID]++
				}
				if next == "" {
					break
				}
				token = next
			}
			assert.Len(t, seen, kv.total)
			for id, n := range seen {
				assert.Equal(t, 1, n, "record %d", id)
			}
			assert.Equal(t, tt.calls, kv.calls)
		})
	}
}
