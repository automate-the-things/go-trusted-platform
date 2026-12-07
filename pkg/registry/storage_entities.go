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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore/entities"
)

// Entity type names the registry metadata is stored under when
// WithMetadataDAO is set. They are part of the persisted key layout;
// renaming one orphans every existing record.
const (
	entityTypeRegistryManifest = "RegistryManifest"
	entityTypeRegistryTag      = "RegistryTag"

	// registryEntityPageSize is the page size of a full manifest walk.
	registryEntityPageSize = 500
)

// RegistryManifest is a persisted image manifest. Its ID is the FNV-1a hash
// of the KV manifest key, so a Save of the same reference is an upsert.
// Like the KV path (which stores manifests with TTL 0) it never expires.
//
// TODO(#2735, #2412): page through PageByIndex(Repository) and declare the
// Repository index and the (Repository, Tag) unique index once the
// go-quicbaas bump (#2735) and the qrdb-backed GenericDAO (row 1, #2412) land.
type RegistryManifest struct {
	ID         uint64        `json:"id"`
	Namespace  string        `json:"namespace"`
	Repository string        `json:"repository"`
	Reference  string        `json:"reference"`
	Digest     string        `json:"digest"`
	Manifest   ImageManifest `json:"manifest"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *RegistryManifest) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *RegistryManifest) SetEntityID(id uint64) { e.ID = id }

// RegistryTag is a persisted tag-to-digest mapping. Its ID is the FNV-1a
// hash of the KV tag key, so (Repository, Tag) is unique by construction.
// Like the KV path (which stores tags with TTL 0) it never expires.
//
// TODO(#2735, #2412): declare the (Repository, Tag) unique index once the
// go-quicbaas bump (#2735) and the qrdb-backed GenericDAO (row 1, #2412) land.
type RegistryTag struct {
	ID         uint64 `json:"id"`
	Namespace  string `json:"namespace"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Digest     string `json:"digest"`

	entities.KeyValueEntity `json:"-"`
}

// EntityID returns the entity's unique identifier.
func (e *RegistryTag) EntityID() uint64 { return e.ID }

// SetEntityID sets the entity's unique identifier.
func (e *RegistryTag) SetEntityID(id uint64) { e.ID = id }

// registryEntityID maps a storage key onto the entity keyspace (FNV-1a 64;
// 0 is reserved for "unset" and maps to 1).
func registryEntityID(key string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(key))
	sum := h.Sum64()
	if sum == 0 {
		return 1
	}
	return sum
}

// refRepository splits a reference into its repository and its tag or
// digest. "repo@sha256:..." splits at the last '@'; a bare digest has no
// repository; "repo:tag" splits at the last ':'.
func refRepository(ref string) (repo, tagOrDigest string) {
	if i := strings.LastIndex(ref, "@"); i >= 0 && isDigestReference(ref) {
		return ref[:i], ref[i+1:]
	}
	if isDigestReference(ref) {
		return "", ref
	}
	return splitRef(ref)
}

// WithMetadataDAO stores manifests and tags as RegistryManifest and
// RegistryTag entities on the platform's quicbaas DAO seam instead of raw
// KV values. Blobs stay on the KV client. A nil storage leaves the KV path.
func WithMetadataDAO(storage quicbaas.Storage, logger *logging.Logger, opts ...quicbaas.DAOOption) StorageOption {
	return func(s *QuicBaaSStorage) {
		if storage == nil {
			return
		}
		s.entityStorage = storage
		s.manifests = quicbaas.NewGenericDAO[*RegistryManifest](storage, entityTypeRegistryManifest,
			func() *RegistryManifest { return &RegistryManifest{} }, logger, opts...)
		s.tags = quicbaas.NewGenericDAO[*RegistryTag](storage, entityTypeRegistryTag,
			func() *RegistryTag { return &RegistryTag{} }, logger, opts...)
	}
}

// storeManifestEntity saves the manifest entity and, for a tag reference,
// its tag entity (the digest the KV storeTag stores).
func (s *QuicBaaSStorage) storeManifestEntity(ctx context.Context, ref string, manifest *ImageManifest) error {
	now := time.Now().UTC()
	manifest.Reference = ref
	if manifest.CreatedAt.IsZero() {
		manifest.CreatedAt = now
	}
	manifest.UpdatedAt = now

	repo, tagOrDigest := refRepository(ref)
	digest := manifest.Config.Digest
	if isDigestReference(ref) {
		digest = tagOrDigest
	}
	entity := &RegistryManifest{
		ID:         registryEntityID(s.manifestKey(ref)),
		Namespace:  s.namespace,
		Repository: repo,
		Reference:  ref,
		Digest:     digest,
		Manifest:   *manifest,
	}
	if err := s.manifests.Save(ctx, entity); err != nil {
		return ErrStorageError{Operation: "store_manifest", Key: ref, Cause: err}
	}

	if !isDigestReference(ref) {
		tag := &RegistryTag{
			ID:         registryEntityID(s.tagKey(ref)),
			Namespace:  s.namespace,
			Repository: repo,
			Tag:        tagOrDigest,
			Digest:     manifest.Config.Digest,
		}
		if err := s.tags.Save(ctx, tag); err != nil {
			return ErrStorageError{Operation: "store_tag", Key: ref, Cause: err}
		}
	}
	return nil
}

// getManifestEntity reads the manifest entity for ref.
func (s *QuicBaaSStorage) getManifestEntity(ctx context.Context, ref string) (*ImageManifest, error) {
	entity, err := s.manifests.Get(ctx, registryEntityID(s.manifestKey(ref)))
	if err != nil {
		var notFound quicbaas.ErrNotFound
		if errors.As(err, &notFound) {
			return nil, ErrManifestNotFound{Reference: ref}
		}
		return nil, ErrStorageError{Operation: "get_manifest", Key: ref, Cause: err}
	}
	manifest := entity.Manifest
	return &manifest, nil
}

// deleteManifestEntity deletes the manifest entity and, for a tag
// reference, the tag entity.
func (s *QuicBaaSStorage) deleteManifestEntity(ctx context.Context, ref string) error {
	if err := s.manifests.Delete(ctx, &RegistryManifest{ID: registryEntityID(s.manifestKey(ref))}); err != nil {
		return ErrStorageError{Operation: "delete_manifest", Key: ref, Cause: err}
	}
	if !isDigestReference(ref) {
		_ = s.tags.Delete(ctx, &RegistryTag{ID: registryEntityID(s.tagKey(ref))})
	}
	return nil
}

// manifestEntityExists reports whether the manifest entity for ref exists.
func (s *QuicBaaSStorage) manifestEntityExists(ctx context.Context, ref string) (bool, error) {
	_, err := s.manifests.Get(ctx, registryEntityID(s.manifestKey(ref)))
	if err == nil {
		return true, nil
	}
	var notFound quicbaas.ErrNotFound
	if errors.As(err, &notFound) {
		return false, nil
	}
	return false, ErrStorageError{Operation: "manifest_exists", Key: ref, Cause: err}
}

// ImportKVMetadata copies manifests stored on the KV path (before
// WithMetadataDAO was turned on) into RegistryManifest and RegistryTag
// entities, so they stay readable on the entity path. A reference that
// already has an entity is skipped: the entity is the newer write. It
// returns how many manifests it copied, and does nothing without
// WithMetadataDAO. The KV records are left in place; running it again
// copies nothing.
func (s *QuicBaaSStorage) ImportKVMetadata(ctx context.Context) (int, error) {
	if ctx == nil {
		return 0, ErrNilContext{Operation: "ImportKVMetadata"}
	}
	if s.closed.Load() {
		return 0, ErrRegistryClosed{}
	}
	if s.manifests == nil {
		return 0, nil
	}

	prefix := s.namespace + "/manifests/"
	imported := 0
	cursor := ""
	for {
		keys, next, hasMore, err := s.client.List(ctx, entityTypeManifest, prefix, registryEntityPageSize, cursor)
		if err != nil {
			return imported, ErrStorageError{Operation: "import_manifests", Cause: err}
		}
		for _, key := range keys {
			ref := strings.TrimPrefix(key, prefix)
			exists, err := s.manifestEntityExists(ctx, ref)
			if err != nil {
				return imported, err
			}
			if exists {
				continue
			}
			data, found, err := s.client.Get(ctx, entityTypeManifest, key)
			if err != nil {
				return imported, ErrStorageError{Operation: "import_manifests", Key: ref, Cause: err}
			}
			if !found {
				continue
			}
			var manifest ImageManifest
			if err := json.Unmarshal(data, &manifest); err != nil {
				return imported, ErrStorageError{Operation: "import_manifests", Key: ref, Cause: err}
			}
			if err := s.storeManifestEntity(ctx, ref, &manifest); err != nil {
				return imported, err
			}
			imported++
		}
		if !hasMore || next == "" || next == cursor {
			return imported, nil
		}
		cursor = next
	}
}

// listManifestEntities lists manifests without a per-item Get: one
// complete paged walk over every manifest entity, filtered by namespace,
// repository and tag prefix. The Cursor names the last reference of the
// previous page (a keyset cursor, not an offset): a manifest deleted
// between two pages never shifts a survivor out of the next page, and
// garbage collection follows these cursors.
//
// TODO(#2735, #2412): page through PageByIndex(Repository) and declare the
// Repository index and the (Repository, Tag) unique index once the
// go-quicbaas bump (#2735) and the qrdb-backed GenericDAO (row 1, #2412) land.
func (s *QuicBaaSStorage) listManifestEntities(ctx context.Context, opts ListOptions) (*ListResult, error) {
	after, err := decodeManifestCursor(opts.Cursor)
	if err != nil {
		return nil, ErrStorageError{Operation: "list_manifests", Cause: err}
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 100
	}

	all, err := s.collectManifestEntities(ctx)
	if err != nil {
		return nil, ErrStorageError{Operation: "list_manifests", Cause: err}
	}

	// The walk returns every entity of the type, so the repository and
	// prefix filter is applied here.
	// Registries with different WithStorageNamespace values may share one
	// backend: a record of another namespace is never listed.
	matched := make([]*RegistryManifest, 0, len(all))
	for _, e := range all {
		if e.Namespace != s.namespace {
			continue
		}
		if opts.Repository != "" {
			if e.Repository != opts.Repository {
				continue
			}
			_, tagOrDigest := refRepository(e.Reference)
			if !strings.HasPrefix(tagOrDigest, opts.Prefix) {
				continue
			}
		}
		matched = append(matched, e)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].Reference < matched[j].Reference })

	offset := 0
	if opts.Cursor != "" {
		offset = sort.Search(len(matched), func(i int) bool { return matched[i].Reference > after })
	}

	result := &ListResult{Manifests: make([]ImageManifest, 0)}
	if offset >= len(matched) {
		return result, nil
	}
	// Compare limit against what remains before adding: offset + limit
	// overflows int for a huge Limit and would panic the slice below.
	end := len(matched)
	if limit < len(matched)-offset {
		end = offset + limit
	}
	for _, e := range matched[offset:end] {
		result.Manifests = append(result.Manifests, e.Manifest)
	}
	if end < len(matched) {
		result.HasMore = true
		result.NextCursor = encodeManifestCursor(matched[end-1].Reference)
	}
	return result, nil
}

// collectManifestEntities returns every manifest entity through a complete
// paged walk (ForEachPage follows each page to the last). It never uses
// Storage.Query: quicbaas.Client.Query returns only the first backend page
// (PageSize 1000, NextPageToken dropped), so a repository with more
// manifests would list short.
// manifestCursorPrefix marks a ListManifests keyset cursor; the rest is the
// base64url (unpadded) encoding of the last listed reference.
const manifestCursorPrefix = "ref:"

func encodeManifestCursor(reference string) string {
	return manifestCursorPrefix + base64.RawURLEncoding.EncodeToString([]byte(reference))
}

// decodeManifestCursor returns the reference a cursor names, "" for no cursor.
func decodeManifestCursor(cursor string) (string, error) {
	if cursor == "" {
		return "", nil
	}
	encoded, ok := strings.CutPrefix(cursor, manifestCursorPrefix)
	if !ok {
		return "", errors.New("invalid cursor: " + cursor)
	}
	ref, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(ref) == 0 {
		return "", errors.New("invalid cursor: " + cursor)
	}
	return string(ref), nil
}

func (s *QuicBaaSStorage) collectManifestEntities(ctx context.Context) ([]*RegistryManifest, error) {
	// One walk over the backend's continuation tokens: the token is an ID
	// cursor, so a record deleted behind it never shifts a later record out
	// of the walk. GenericDAO.ForEachPage re-lists the backend per page and
	// slices by offset, which skips a survivor when an earlier record is
	// deleted between pages, and garbage collection reads this listing.
	var out []*RegistryManifest
	shardID := s.manifests.ShardID()
	token := ""
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		records, next, err := s.entityStorage.List(ctx, entityTypeRegistryManifest, registryEntityPageSize, token, shardID)
		if err != nil {
			return nil, err
		}
		for _, rec := range records {
			e := &RegistryManifest{}
			if err := datastore.DecodeEntity(rec.Data, e); err != nil {
				return nil, fmt.Errorf("decode manifest record %d: %w", rec.ID, err)
			}
			out = append(out, e)
		}
		if next == "" || next == token {
			return out, nil
		}
		token = next
	}
}
