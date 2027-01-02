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

package registry

import (
	"context"
	"testing"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
)

// pagedStorageClient caps every List page at max keys and records each
// cursor it is asked for, so Registry.List must walk several storage
// pages without changing its own page size.
type pagedStorageClient struct {
	*mockStorageClient
	max     int
	cursors []string
}

func (p *pagedStorageClient) List(ctx context.Context, entityType, prefix string, limit int, cursor string) ([]string, string, bool, error) {
	p.mu.Lock()
	p.cursors = append(p.cursors, cursor)
	p.mu.Unlock()
	if limit <= 0 || limit > p.max {
		limit = p.max
	}
	return p.mockStorageClient.List(ctx, entityType, prefix, limit, cursor)
}

func (p *pagedStorageClient) nonEmptyCursors() int {
	p.mu.RLock()
	defer p.mu.RUnlock()
	n := 0
	for _, c := range p.cursors {
		if c != "" {
			n++
		}
	}
	return n
}

// TestRegistry964_ListWalksEveryStoragePage lists through a storage
// client that answers two keys per page: the unlimited list, the Limit=2
// pages and the repository filter must each see every tag row once and
// no digest-keyed copy, which a walk that stops after the first storage
// page cannot produce.
func TestRegistry964_ListWalksEveryStoragePage(t *testing.T) {
	client := &pagedStorageClient{mockStorageClient: newMockStorageClient(), max: 2}
	storage, err := NewQuicBaaSStorage(client)
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage: %v", err)
	}
	reg, err := NewRegistry(validTestConfig(), testLogger(), WithStorage(storage))
	if err != nil {
		t.Fatalf("NewRegistry: %v", err)
	}
	t.Cleanup(func() { _ = reg.Close() })
	a := NewGRPCAdapter(reg)
	ctx := context.Background()

	pushed := []string{"apps/api:v1", "apps/api:v2", "apps/web:v1", "apps/web:v2", "apps/web:v3"}
	for _, ref := range pushed {
		repo, tag := splitRef(ref)
		meta := &grpcapi.RegistryPushMetadata{Repository: repo, Tag: tag}
		if _, err := a.Push(ctx, &grpcapi.RegistryPushRequest{Metadata: meta, Data: pushEnvelope(t, []byte("layer "+ref))}); err != nil {
			t.Fatalf("Push %s: %v", ref, err)
		}
	}
	// Digest-keyed copies sit between the tag keys across page boundaries.
	for _, ref := range []string{"apps/api:v1", "apps/web:v2"} {
		repo, tag := splitRef(ref)
		if _, err := reg.PutManifest(ctx, repo, tag, "application/vnd.oci.image.manifest.v1+json", ociTestManifest()); err != nil {
			t.Fatalf("PutManifest %s: %v", ref, err)
		}
	}

	refsOf := func(opts RegistryListOptions) []string {
		t.Helper()
		list, err := reg.List(ctx, opts)
		if err != nil {
			t.Fatalf("List(%+v): %v", opts, err)
		}
		out := make([]string, 0, len(list))
		for _, m := range list {
			if _, tag := splitRef(m.Reference); isHex64(tag) {
				t.Errorf("List(%+v) shows the digest-keyed copy %s", opts, m.Reference)
			}
			out = append(out, m.Reference)
		}
		return out
	}

	all := refsOf(RegistryListOptions{})
	if got := client.nonEmptyCursors(); got < 2 {
		t.Errorf("unlimited List reached %d non-empty storage cursors, want at least 2 (cursors %q)", got, client.cursors)
	}
	seen := map[string]bool{}
	for _, r := range all {
		if seen[r] {
			t.Errorf("unlimited list has %s twice: %v", r, all)
		}
		seen[r] = true
	}
	if len(all) != len(pushed) {
		t.Fatalf("unlimited list = %v, want the %d tag rows %v", all, len(pushed), pushed)
	}
	for _, r := range pushed {
		if !seen[r] {
			t.Errorf("unlimited list = %v, missing %s", all, r)
		}
	}

	var joined []string
	for _, off := range []int{0, 2, 4} {
		page := refsOf(RegistryListOptions{Limit: 2, Offset: off})
		if off == 4 && len(page) != 1 {
			t.Errorf("last Limit 2 page = %v, want one row", page)
		}
		joined = append(joined, page...)
	}
	if len(joined) != len(all) {
		t.Fatalf("Limit 2 pages = %v, want %v", joined, all)
	}
	for i := range all {
		if joined[i] != all[i] {
			t.Errorf("Limit 2 pages = %v, want %v (in order, no overlap)", joined, all)
			break
		}
	}

	web := refsOf(RegistryListOptions{Repository: "apps/web"})
	if len(web) != 3 {
		t.Fatalf("Repository apps/web = %v, want its three rows", web)
	}
	for _, r := range web {
		if repo, _ := splitRef(r); repo != "apps/web" {
			t.Errorf("Repository apps/web lists %s", r)
		}
	}
}
