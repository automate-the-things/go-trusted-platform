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
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
)

// countingStorage counts the Get, Query and List calls the entity path
// makes on the quicbaas storage seam.
type countingStorage struct {
	*quicbaas.MockStorage
	gets, queries, lists atomic.Int64
}

func (c *countingStorage) Get(ctx context.Context, entityType string, id uint64, shardID uint64) ([]byte, bool, error) {
	c.gets.Add(1)
	return c.MockStorage.Get(ctx, entityType, id, shardID)
}

func (c *countingStorage) Query(ctx context.Context, entityType, indexField string, value []byte, shardID uint64) ([]*service.Entity, error) {
	c.queries.Add(1)
	return c.MockStorage.Query(ctx, entityType, indexField, value, shardID)
}

func (c *countingStorage) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error) {
	c.lists.Add(1)
	return c.MockStorage.List(ctx, entityType, pageSize, pageToken, shardID)
}

func (c *countingStorage) reset() {
	c.gets.Store(0)
	c.queries.Store(0)
	c.lists.Store(0)
}

// countingKVClient counts the KV client's List calls.
type countingKVClient struct {
	*mockStorageClient
	lists atomic.Int64
}

func (c *countingKVClient) List(ctx context.Context, entityType, prefix string, limit int, cursor string) ([]string, string, bool, error) {
	c.lists.Add(1)
	return c.mockStorageClient.List(ctx, entityType, prefix, limit, cursor)
}

func newEntityStorage(t *testing.T) (*QuicBaaSStorage, *countingStorage, *mockStorageClient) {
	t.Helper()
	mock := quicbaas.NewMockStorage()
	if err := mock.Start(context.Background()); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	counting := &countingStorage{MockStorage: mock}
	client := newMockStorageClient()
	s, err := NewQuicBaaSStorage(client, WithMetadataDAO(counting, logging.DefaultLogger()))
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage: %v", err)
	}
	return s, counting, client
}

func entityTestManifest(configDigest string) *ImageManifest {
	return &ImageManifest{
		SchemaVersion: 2,
		MediaType:     "application/vnd.oci.image.manifest.v1+json",
		Config:        Descriptor{Digest: configDigest},
		Layers:        []Descriptor{{Digest: "sha256:" + strings.Repeat("b", 64)}},
	}
}

func storeRefs(t *testing.T, s *QuicBaaSStorage, refs ...string) {
	t.Helper()
	for _, ref := range refs {
		if err := s.StoreManifest(context.Background(), ref, entityTestManifest("sha256:"+strings.Repeat("a", 64))); err != nil {
			t.Fatalf("StoreManifest(%s): %v", ref, err)
		}
	}
}

func TestEntityStorage_ManifestRoundTrip(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)

	in := entityTestManifest("sha256:" + strings.Repeat("c", 64))
	if err := s.StoreManifest(ctx, "apps/web:v1", in); err != nil {
		t.Fatalf("StoreManifest: %v", err)
	}
	got, err := s.GetManifest(ctx, "apps/web:v1")
	if err != nil {
		t.Fatalf("GetManifest: %v", err)
	}
	if got.SchemaVersion != 2 || len(got.Layers) != 1 || got.Layers[0].Digest != in.Layers[0].Digest || got.Reference != "apps/web:v1" {
		t.Fatalf("round trip mismatch: %+v", got)
	}
	if ok, err := s.ManifestExists(ctx, "apps/web:v1"); err != nil || !ok {
		t.Fatalf("ManifestExists = %v, %v; want true", ok, err)
	}
	if err := s.DeleteManifest(ctx, "apps/web:v1"); err != nil {
		t.Fatalf("DeleteManifest: %v", err)
	}
	_, err = s.GetManifest(ctx, "apps/web:v1")
	var notFound ErrManifestNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("GetManifest after delete = %v; want ErrManifestNotFound", err)
	}
	if ok, err := s.ManifestExists(ctx, "apps/web:v1"); err != nil || ok {
		t.Fatalf("ManifestExists after delete = %v, %v; want false", ok, err)
	}
	if n := counting.Count(entityTypeRegistryTag); n != 0 {
		t.Fatalf("RegistryTag entities after delete = %d; want 0", n)
	}
}

func TestEntityStorage_TagEntityPerRepositoryTag(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)

	configDigest := "sha256:" + strings.Repeat("d", 64)
	for i := 0; i < 2; i++ {
		if err := s.StoreManifest(ctx, "apps/web:v1", entityTestManifest(configDigest)); err != nil {
			t.Fatalf("StoreManifest: %v", err)
		}
	}
	if n := counting.Count(entityTypeRegistryManifest); n != 1 {
		t.Fatalf("RegistryManifest entities = %d; want 1", n)
	}
	if n := counting.Count(entityTypeRegistryTag); n != 1 {
		t.Fatalf("RegistryTag entities = %d; want 1", n)
	}
	data, found, err := counting.MockStorage.Get(ctx, entityTypeRegistryTag, registryEntityID(s.tagKey("apps/web:v1")), 0)
	if err != nil || !found {
		t.Fatalf("tag entity get = %v, %v", found, err)
	}
	var tag RegistryTag
	if err := datastore.DecodeEntity(data, &tag); err != nil {
		t.Fatalf("decode tag: %v", err)
	}
	if tag.Repository != "apps/web" || tag.Tag != "v1" || tag.Digest != configDigest {
		t.Fatalf("tag entity = %+v", tag)
	}
}

func TestEntityStorage_ListRepository_NoPerItemGet(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)

	storeRefs(t, s, "apps/web:v1", "apps/web:v2", "apps/web:v3", "apps/web:v4", "apps/web:v5",
		"apps/webx:v1", "apps/webx:v2", "apps/web@sha256:"+strings.Repeat("e", 64))
	counting.reset()

	res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web"})
	if err != nil {
		t.Fatalf("ListManifests: %v", err)
	}
	if len(res.Manifests) != 6 {
		t.Fatalf("listed %d manifests; want 6", len(res.Manifests))
	}
	for _, m := range res.Manifests {
		if repo, _ := refRepository(m.Reference); repo != "apps/web" {
			t.Fatalf("listed %q outside apps/web", m.Reference)
		}
	}
	if n := counting.gets.Load(); n != 0 {
		t.Fatalf("Get calls = %d; want 0", n)
	}
	// Storage.Query returns only the first backend page, so the listing
	// walks every page with List instead.
	if n := counting.queries.Load(); n != 0 {
		t.Fatalf("Query calls = %d; want 0", n)
	}
	if n := counting.lists.Load(); n == 0 {
		t.Fatalf("List calls = 0; want a paged walk")
	}
}

func TestEntityStorage_ListCursorPaging(t *testing.T) {
	ctx := context.Background()
	s, _, _ := newEntityStorage(t)
	storeRefs(t, s, "apps/web:v3", "apps/web:v1", "apps/web:v5", "apps/web:v2", "apps/web:v4")

	wantSizes := []int{2, 2, 1}
	wantMore := []bool{true, true, false}
	cursor := ""
	var seen []string
	for i := range wantSizes {
		res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web", Limit: 2, Cursor: cursor})
		if err != nil {
			t.Fatalf("page %d: %v", i, err)
		}
		if len(res.Manifests) != wantSizes[i] || res.HasMore != wantMore[i] {
			t.Fatalf("page %d: %d manifests, HasMore %v", i, len(res.Manifests), res.HasMore)
		}
		for _, m := range res.Manifests {
			seen = append(seen, m.Reference)
		}
		cursor = res.NextCursor
		if wantMore[i] && cursor == "" {
			t.Fatalf("page %d: empty NextCursor with HasMore", i)
		}
	}
	want := []string{"apps/web:v1", "apps/web:v2", "apps/web:v3", "apps/web:v4", "apps/web:v5"}
	if strings.Join(seen, ",") != strings.Join(want, ",") {
		t.Fatalf("paged refs = %v; want %v", seen, want)
	}

	if _, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web", Cursor: "bogus"}); err == nil {
		t.Fatal("bad cursor: want error")
	}
}

func TestEntityStorage_ListPrefixAndAll(t *testing.T) {
	ctx := context.Background()
	s, counting, _ := newEntityStorage(t)
	storeRefs(t, s, "apps/web:v1", "apps/web:v2", "apps/web:latest", "apps/webx:v1", "lib/db:v1")

	res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web", Prefix: "v"})
	if err != nil {
		t.Fatalf("ListManifests prefix: %v", err)
	}
	if len(res.Manifests) != 2 {
		t.Fatalf("prefix listed %d; want 2", len(res.Manifests))
	}

	counting.reset()
	res, err = s.ListManifests(ctx, ListOptions{})
	if err != nil {
		t.Fatalf("ListManifests all: %v", err)
	}
	if len(res.Manifests) != 5 {
		t.Fatalf("all listed %d; want 5", len(res.Manifests))
	}
	if n := counting.gets.Load(); n != 0 {
		t.Fatalf("Get calls = %d; want 0", n)
	}
}

func TestEntityStorage_BlobsStayOnClient(t *testing.T) {
	ctx := context.Background()
	s, counting, client := newEntityStorage(t)

	digest := "sha256:" + strings.Repeat("f", 64)
	if err := s.StoreBlob(ctx, digest, []byte("layer")); err != nil {
		t.Fatalf("StoreBlob: %v", err)
	}
	got, err := s.GetBlob(ctx, digest)
	if err != nil || string(got) != "layer" {
		t.Fatalf("GetBlob = %q, %v", got, err)
	}
	client.mu.RLock()
	_, ok := client.data[entityTypeBlob+":"+s.blobKey(digest)]
	client.mu.RUnlock()
	if !ok {
		t.Fatal("blob not on the KV client")
	}
	if n := counting.Count(entityTypeBlob); n != 0 {
		t.Fatalf("DAO storage holds %d blobs; want 0", n)
	}
	if n := counting.Count(entityTypeRegistryManifest); n != 0 {
		t.Fatalf("DAO storage holds %d manifests; want 0", n)
	}
}

func TestEntityStorage_NoOptionUnchanged(t *testing.T) {
	ctx := context.Background()
	client := &countingKVClient{mockStorageClient: newMockStorageClient()}
	s, err := NewQuicBaaSStorage(client)
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage: %v", err)
	}
	if s.manifests != nil || s.tags != nil {
		t.Fatal("entity DAOs set without WithMetadataDAO")
	}
	storeRefs(t, s, "apps/web:v1")
	res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web"})
	if err != nil {
		t.Fatalf("ListManifests: %v", err)
	}
	if len(res.Manifests) != 1 {
		t.Fatalf("listed %d; want 1", len(res.Manifests))
	}
	if n := client.lists.Load(); n != 1 {
		t.Fatalf("KV List calls = %d; want 1", n)
	}

	// A nil storage keeps the KV path.
	s2, err := NewQuicBaaSStorage(newMockStorageClient(), WithMetadataDAO(nil, logging.DefaultLogger()))
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage nil DAO: %v", err)
	}
	if s2.manifests != nil {
		t.Fatal("nil storage set the entity DAO")
	}
}

// TestEntityStorage_ImportKVMetadata checks that manifests a node stored
// on the KV path stay readable once WithMetadataDAO is turned on:
// ImportKVMetadata copies them into entities, with their tags, and a
// second run imports nothing and overwrites nothing.
func TestEntityStorage_ImportKVMetadata(t *testing.T) {
	ctx := context.Background()
	client := newMockStorageClient()
	kv, err := NewQuicBaaSStorage(client)
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage KV: %v", err)
	}
	storeRefs(t, kv, "apps/web:v1", "apps/web:v2", "apps/api:v1")

	mock := quicbaas.NewMockStorage()
	if err := mock.Start(ctx); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	counting := &countingStorage{MockStorage: mock}
	s, err := NewQuicBaaSStorage(client, WithMetadataDAO(counting, logging.DefaultLogger()))
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage DAO: %v", err)
	}

	// An entity already written on the DAO path is newer than its KV copy.
	newer := entityTestManifest("sha256:" + strings.Repeat("e", 64))
	if err := s.StoreManifest(ctx, "apps/web:v2", newer); err != nil {
		t.Fatalf("StoreManifest: %v", err)
	}

	n, err := s.ImportKVMetadata(ctx)
	if err != nil {
		t.Fatalf("ImportKVMetadata: %v", err)
	}
	if n != 2 {
		t.Fatalf("imported %d; want 2", n)
	}
	for _, ref := range []string{"apps/web:v1", "apps/api:v1"} {
		if _, err := s.GetManifest(ctx, ref); err != nil {
			t.Fatalf("GetManifest(%s) after import: %v", ref, err)
		}
	}
	got, err := s.GetManifest(ctx, "apps/web:v2")
	if err != nil {
		t.Fatalf("GetManifest(apps/web:v2): %v", err)
	}
	if got.Config.Digest != newer.Config.Digest {
		t.Fatalf("apps/web:v2 digest = %s; the import overwrote the entity", got.Config.Digest)
	}
	if c := counting.Count(entityTypeRegistryTag); c != 3 {
		t.Fatalf("RegistryTag entities = %d; want 3", c)
	}
	res, err := s.ListManifests(ctx, ListOptions{Repository: "apps/web"})
	if err != nil {
		t.Fatalf("ListManifests: %v", err)
	}
	if len(res.Manifests) != 2 {
		t.Fatalf("listed %d apps/web manifests; want 2", len(res.Manifests))
	}

	n, err = s.ImportKVMetadata(ctx)
	if err != nil {
		t.Fatalf("second ImportKVMetadata: %v", err)
	}
	if n != 0 {
		t.Fatalf("second import copied %d; want 0", n)
	}

	// Without WithMetadataDAO there is nothing to import into.
	if n, err := kv.ImportKVMetadata(ctx); err != nil || n != 0 {
		t.Fatalf("KV-only ImportKVMetadata = %d, %v; want 0, nil", n, err)
	}
}

// listRefs lists every manifest reference opts selects on s, following
// NextCursor to the end; it fails on a duplicate or a runaway cursor.
func listRefs(t *testing.T, s *QuicBaaSStorage, opts ListOptions) (refs []string, pages int) {
	t.Helper()
	seen := make(map[string]bool)
	for {
		res, err := s.ListManifests(context.Background(), opts)
		if err != nil {
			t.Fatalf("ListManifests(%+v): %v", opts, err)
		}
		pages++
		for _, m := range res.Manifests {
			if seen[m.Reference] {
				t.Fatalf("listed %q twice", m.Reference)
			}
			seen[m.Reference] = true
			refs = append(refs, m.Reference)
		}
		if !res.HasMore {
			if res.NextCursor != "" {
				t.Fatalf("HasMore false with NextCursor %q", res.NextCursor)
			}
			break
		}
		if res.NextCursor == "" || pages > 20 {
			t.Fatalf("HasMore with cursor %q after %d pages", res.NextCursor, pages)
		}
		opts.Cursor = res.NextCursor
	}
	slices.Sort(refs)
	return refs, pages
}

func TestEntityStorage_NamespacesShareBackend(t *testing.T) {
	mock := quicbaas.NewMockStorage()
	if err := mock.Start(context.Background()); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	newNS := func(ns string) *QuicBaaSStorage {
		s, err := NewQuicBaaSStorage(newMockStorageClient(), WithStorageNamespace(ns),
			WithMetadataDAO(mock, logging.DefaultLogger()))
		if err != nil {
			t.Fatalf("NewQuicBaaSStorage(%s): %v", ns, err)
		}
		return s
	}
	a, b := newNS("tenant-a"), newNS("tenant-b")
	storeRefs(t, a, "apps/web:v1", "apps/web:v2", "apps/api:v1")
	storeRefs(t, b, "apps/web:v1", "apps/db:v1")

	for _, tc := range []struct {
		name string
		s    *QuicBaaSStorage
		opts ListOptions
		want []string
	}{
		{"a unfiltered", a, ListOptions{}, []string{"apps/api:v1", "apps/web:v1", "apps/web:v2"}},
		{"a repository", a, ListOptions{Repository: "apps/web"}, []string{"apps/web:v1", "apps/web:v2"}},
		{"b unfiltered", b, ListOptions{}, []string{"apps/db:v1", "apps/web:v1"}},
		{"b repository", b, ListOptions{Repository: "apps/web"}, []string{"apps/web:v1"}},
		{"b other repository", b, ListOptions{Repository: "apps/api"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := listRefs(t, tc.s, tc.opts)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("listed %v; want %v", got, tc.want)
			}
		})
	}
}

// truncatingStorage answers Query with the first backend page only, as
// quicbaas.Client.Query does (one PageSize 1000 request, NextPageToken
// dropped). List pages through every record with a NextPageToken.
type truncatingStorage struct {
	*quicbaas.MockStorage
	queryPage int
}

func (c *truncatingStorage) Query(ctx context.Context, entityType, indexField string, value []byte, shardID uint64) ([]*service.Entity, error) {
	rows, err := c.MockStorage.Query(ctx, entityType, indexField, value, shardID)
	if err != nil || len(rows) <= c.queryPage {
		return rows, err
	}
	return rows[:c.queryPage], nil
}

func TestEntityStorage_ListRepository_PastFirstBackendPage(t *testing.T) {
	mock := quicbaas.NewMockStorage()
	if err := mock.Start(context.Background()); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	trunc := &truncatingStorage{MockStorage: mock, queryPage: 1000}
	s, err := NewQuicBaaSStorage(newMockStorageClient(), WithMetadataDAO(trunc, logging.DefaultLogger()))
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage: %v", err)
	}

	const n = 1201
	want := make([]string, 0, n)
	for i := 0; i < n; i++ {
		want = append(want, fmt.Sprintf("apps/web:v%04d", i))
	}
	storeRefs(t, s, want...)
	storeRefs(t, s, "apps/api:v1")

	got, pages := listRefs(t, s, ListOptions{Repository: "apps/web", Limit: 500})
	if !slices.Equal(got, want) {
		t.Fatalf("listed %d manifests of apps/web; want %d", len(got), n)
	}
	if pages != 3 {
		t.Fatalf("listing took %d pages of 500; want 3", pages)
	}

	all, _ := listRefs(t, s, ListOptions{Limit: 1000})
	if len(all) != n+1 {
		t.Fatalf("unfiltered listing = %d manifests; want %d", len(all), n+1)
	}
}

// deletingStorage deletes the lowest-ID manifest record once, right after
// the first backend List call returns: a garbage-collection run that
// removes an image while another listing is mid-walk.
type deletingStorage struct {
	*quicbaas.MockStorage
	t          *testing.T
	shardID    uint64
	deleted    bool
	deletedRef string
}

func (d *deletingStorage) List(ctx context.Context, entityType string, pageSize uint64, pageToken string, shardID uint64) ([]*service.Entity, string, error) {
	entities, next, err := d.MockStorage.List(ctx, entityType, pageSize, pageToken, shardID)
	if err != nil || d.deleted || entityType != entityTypeRegistryManifest {
		return entities, next, err
	}
	d.deleted = true
	first, _, ferr := d.MockStorage.List(ctx, entityType, 1, "", d.shardID)
	if ferr != nil || len(first) != 1 {
		d.t.Fatalf("read lowest manifest record: %v (%d records)", ferr, len(first))
	}
	var m RegistryManifest
	if derr := datastore.DecodeEntity(first[0].Data, &m); derr != nil {
		d.t.Fatalf("decode lowest manifest record: %v", derr)
	}
	d.deletedRef = m.Reference
	if derr := d.Delete(ctx, entityType, first[0].ID, d.shardID); derr != nil {
		d.t.Fatalf("delete lowest manifest record: %v", derr)
	}
	return entities, next, err
}

// TestEntityStorage_ListSurvivesDeleteMidWalk: a manifest deleted from the
// first backend page while the listing walks must not shift a surviving
// manifest out of the result (Codex 6206708902 P1: offset re-scans skipped
// the 501st manifest, and garbage collection reads this listing).
func TestEntityStorage_ListSurvivesDeleteMidWalk(t *testing.T) {
	mock := quicbaas.NewMockStorage()
	if err := mock.Start(context.Background()); err != nil {
		t.Fatalf("start mock storage: %v", err)
	}
	del := &deletingStorage{MockStorage: mock, t: t, deleted: true}
	s, err := NewQuicBaaSStorage(newMockStorageClient(), WithMetadataDAO(del, logging.DefaultLogger()))
	if err != nil {
		t.Fatalf("NewQuicBaaSStorage: %v", err)
	}
	del.shardID = s.manifests.ShardID()

	const n = registryEntityPageSize + 1
	refs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		refs = append(refs, fmt.Sprintf("apps/web:v%04d", i))
	}
	storeRefs(t, s, refs...)

	del.deleted = false
	got, _ := listRefs(t, s, ListOptions{Limit: 1000})
	if del.deletedRef == "" {
		t.Fatal("no manifest was deleted during the walk")
	}
	for _, ref := range refs {
		if ref == del.deletedRef {
			continue
		}
		if !slices.Contains(got, ref) {
			t.Fatalf("surviving manifest %s missing from the listing (%d listed, %s deleted mid-walk)", ref, len(got), del.deletedRef)
		}
	}
}

// TestEntityStorage_ListLimitOverflow: a huge Limit past a cursor must not
// overflow offset+limit into a negative slice bound (Codex 6206708902 P1).
func TestEntityStorage_ListLimitOverflow(t *testing.T) {
	s, _, _ := newEntityStorage(t)
	storeRefs(t, s, "apps/web:v1", "apps/web:v2")

	first, err := s.ListManifests(context.Background(), ListOptions{Limit: 1})
	if err != nil || !first.HasMore {
		t.Fatalf("ListManifests page 1: HasMore %v, err %v", first != nil && first.HasMore, err)
	}
	res, err := s.ListManifests(context.Background(), ListOptions{Cursor: first.NextCursor, Limit: math.MaxInt})
	if err != nil {
		t.Fatalf("ListManifests: %v", err)
	}
	if len(res.Manifests) != 1 || res.Manifests[0].Reference != "apps/web:v2" || res.HasMore {
		t.Fatalf("page = %d manifests, HasMore %v; want [apps/web:v2], false", len(res.Manifests), res.HasMore)
	}
}

// A manifest deleted between two public ListManifests pages does not shift
// a survivor out of the next page: garbage collection follows these cursors
// and must see every manifest that still references a blob.
func TestEntityStorage_ListSurvivesDeleteBetweenPages(t *testing.T) {
	s, _, _ := newEntityStorage(t)
	ctx := context.Background()

	const n = 501
	refs := make([]string, 0, n)
	for i := 0; i < n; i++ {
		refs = append(refs, fmt.Sprintf("apps/web:v%04d", i))
	}
	storeRefs(t, s, refs...)

	first, err := s.ListManifests(ctx, ListOptions{Limit: 500})
	if err != nil {
		t.Fatalf("ListManifests page 1: %v", err)
	}
	if len(first.Manifests) != 500 || !first.HasMore {
		t.Fatalf("page 1 = %d manifests, HasMore %v; want 500, true", len(first.Manifests), first.HasMore)
	}
	if err := s.DeleteManifest(ctx, refs[0]); err != nil {
		t.Fatalf("DeleteManifest(%s): %v", refs[0], err)
	}

	second, err := s.ListManifests(ctx, ListOptions{Limit: 500, Cursor: first.NextCursor})
	if err != nil {
		t.Fatalf("ListManifests page 2: %v", err)
	}
	if len(second.Manifests) != 1 || second.Manifests[0].Reference != refs[n-1] || second.HasMore {
		t.Fatalf("page 2 = %d manifests, HasMore %v; want [%s], false", len(second.Manifests), second.HasMore, refs[n-1])
	}
}
