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

package quicbaas

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"testing"
	"time"

	quicbaassdk "github.com/jeremyhahn/go-quicbaas/sdk/go"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNextPageToken(t *testing.T) {
	tests := []struct {
		name     string
		pageSize uint64
		count    int
		token    string
		want     string
	}{
		{"fewer than a page", 100, 99, "99", "99"},
		{"a full page", 100, 100, "100", "100"},
		{"more than a page", 100, 101, "100", ""},
		{"no entities", 100, 0, "7", "7"},
		{"default page size, a full page", 0, 100, "100", "100"},
		{"default page size, more than a page", 0, 101, "100", ""},
		{"empty token, a full page", 100, 100, "", ""},
		{"empty token, more than a page", 100, 101, "", ""},
		{"largest int page size", math.MaxInt, 3, "3", "3"},
		{"page size one above the largest int", math.MaxInt + 1, 3, "3", "3"},
		{"largest page size", math.MaxUint64, 3, "3", "3"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, NextPageToken(tt.pageSize, tt.count, tt.token))
		})
	}
}

// maxListCalls ends a test whose caller keeps asking for pages.
const maxListCalls = 10

// pagingKV lists records 1 to total. With joined set it ignores the page
// token and answers every record with the first page's token, as the
// in-process transport does over a server that sends all pages; otherwise it
// answers one page at a time.
type pagingKV struct {
	quicbaassdk.KVClient
	total  int
	joined bool
	calls  int
}

func (k *pagingKV) List(_ context.Context, req *service.ListRequest) (*service.ListResponse, error) {
	k.calls++
	if k.calls > maxListCalls {
		return nil, fmt.Errorf("list called more than %d times", maxListCalls)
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

type pagingSDK struct {
	quicbaassdk.Client
	kv *pagingKV
}

func (s pagingSDK) KV() quicbaassdk.KVClient { return s.kv }

// TestList_FollowsTokenToTheEnd: a caller that follows the page token until
// it is empty gets every record once from both kinds of server.
func TestList_FollowsTokenToTheEnd(t *testing.T) {
	type lister interface {
		List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error)
	}
	callers := map[string]func(t *testing.T, kv *pagingKV) lister{
		"Client": func(_ *testing.T, kv *pagingKV) lister {
			c := &Client{config: &Config{RequestTimeout: time.Second}, sdk: pagingSDK{kv: kv}}
			c.started.Store(true)
			return c
		},
		"SDKStorage": func(t *testing.T, kv *pagingKV) lister {
			st, err := NewSDKStorage(pagingSDK{kv: kv})
			require.NoError(t, err)
			require.NoError(t, st.Start(context.Background()))
			return st
		},
	}
	servers := []struct {
		name  string
		kv    pagingKV
		calls int
	}{
		{"joined pages, 101 records", pagingKV{total: 101, joined: true}, 1},
		{"joined pages, 250 records", pagingKV{total: 250, joined: true}, 1},
		{"real pages, 250 records", pagingKV{total: 250}, 3},
	}
	for caller, build := range callers {
		for _, srv := range servers {
			t.Run(caller+"/"+srv.name, func(t *testing.T) {
				kv := srv.kv
				l := build(t, &kv)
				seen := map[uint64]int{}
				token := ""
				for {
					entities, next, err := l.List(context.Background(), "Thing", 100, token, 0)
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
				assert.Equal(t, srv.calls, kv.calls)
			})
		}
	}
}
