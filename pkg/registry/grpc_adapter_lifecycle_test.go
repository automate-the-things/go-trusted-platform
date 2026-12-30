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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"testing"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
)

func TestGRPCAdapter964_PushPullStreamListDeleteLifecycle(t *testing.T) {
	reg := newTestRegistry(t)
	a := NewGRPCAdapter(reg)
	ctx := context.Background()

	meta := &grpcapi.RegistryPushMetadata{Repository: "apps/web", Tag: "v1"}
	if _, err := a.Push(ctx, &grpcapi.RegistryPushRequest{Metadata: meta, Data: pushEnvelope(t, []byte("layer"))}); err != nil {
		t.Fatalf("Push: %v", err)
	}

	stream, err := a.PullStream(ctx, &grpcapi.RegistryPullRequest{Repository: "apps/web", Reference: "v1"})
	if err != nil {
		t.Fatalf("PullStream: %v", err)
	}
	data, err := io.ReadAll(stream.Reader)
	if err != nil {
		t.Fatalf("read stream: %v", err)
	}
	if int64(len(data)) != stream.TotalSize {
		t.Errorf("stream carried %d bytes, TotalSize = %d", len(data), stream.TotalSize)
	}
	var pulled Image
	if err := json.Unmarshal(data, &pulled); err != nil {
		t.Fatalf("decode stream: %v", err)
	}
	if len(pulled.Layers) != 1 || !bytes.Equal(pulled.Layers[0].Content, []byte("layer")) {
		t.Errorf("streamed layers = %+v, want the one pushed layer", pulled.Layers)
	}

	// The OCI /v2/ path stores a digest-keyed copy beside the tag; List
	// must show the image once.
	if _, err := reg.PutManifest(ctx, "alpine", "3.20", "application/vnd.oci.image.manifest.v1+json", ociTestManifest()); err != nil {
		t.Fatalf("PutManifest: %v", err)
	}
	list, err := a.List(ctx, &grpcapi.RegistryListRequest{})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	rows := map[string]int{}
	for _, art := range list.Artifacts {
		rows[art.Repository+":"+art.Tag]++
		if isHex64(art.Tag) {
			t.Errorf("List shows the digest-keyed copy %s:%s", art.Repository, art.Tag)
		}
	}
	if rows["apps/web:v1"] != 1 || rows["alpine:3.20"] != 1 {
		t.Errorf("List rows = %v, want apps/web:v1 and alpine:3.20 once each", rows)
	}
	if int(list.Total) != len(list.Artifacts) {
		t.Errorf("Total = %d, want %d", list.Total, len(list.Artifacts))
	}

	del, err := a.Delete(ctx, &grpcapi.RegistryDeleteRequest{Repository: "apps/web", Reference: "v1"})
	if err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if del.Timestamp.IsZero() {
		t.Error("Delete returned a zero timestamp")
	}
	_, err = a.Pull(ctx, &grpcapi.RegistryPullRequest{Repository: "apps/web", Reference: "v1"})
	var notFound grpcapi.ErrArtifactNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("Pull after Delete error = %v, want ErrArtifactNotFound", err)
	}
}

func TestGRPCAdapter964_DeleteOfAnAbsentImageIsNotFound(t *testing.T) {
	a := NewGRPCAdapter(newTestRegistry(t))
	_, err := a.Delete(context.Background(), &grpcapi.RegistryDeleteRequest{Repository: "apps/none", Reference: "v1"})
	var notFound grpcapi.ErrArtifactNotFound
	if !errors.As(err, &notFound) {
		t.Fatalf("Delete error = %v, want ErrArtifactNotFound", err)
	}
	if notFound.Repository != "apps/none" || notFound.Reference != "v1" {
		t.Errorf("ErrArtifactNotFound = %+v, want apps/none v1", notFound)
	}
}

func TestGRPCAdapter964_RequestsWithoutAReferenceAreRefused(t *testing.T) {
	a := NewGRPCAdapter(newTestRegistry(t))
	ctx := context.Background()
	tests := []struct {
		name string
		call func() error
		want error
	}{
		{"Push nil request", func() error { _, err := a.Push(ctx, nil); return err }, grpcapi.ErrMissingPushMetadata{}},
		{"Push without metadata", func() error {
			_, err := a.Push(ctx, &grpcapi.RegistryPushRequest{Data: []byte("{}")})
			return err
		}, grpcapi.ErrMissingPushMetadata{}},
		{"PullStream nil request", func() error { _, err := a.PullStream(ctx, nil); return err }, grpcapi.ErrMissingReference{}},
		{"Delete nil request", func() error { _, err := a.Delete(ctx, nil); return err }, grpcapi.ErrMissingReference{}},
		{"Delete empty reference", func() error {
			_, err := a.Delete(ctx, &grpcapi.RegistryDeleteRequest{})
			return err
		}, grpcapi.ErrMissingReference{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.call(); !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %T", err, tt.want)
			}
		})
	}
}

func TestGRPCAdapter964_ListOfAClosedRegistryFails(t *testing.T) {
	reg := newTestRegistry(t)
	a := NewGRPCAdapter(reg)
	if err := reg.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := a.List(context.Background(), nil); !errors.As(err, &ErrRegistryClosed{}) {
		t.Fatalf("List error = %v, want ErrRegistryClosed", err)
	}
}

func TestGRPCAdapter964_ListFiltersByRepositoryAndPages(t *testing.T) {
	reg := newTestRegistry(t)
	a := NewGRPCAdapter(reg)
	ctx := context.Background()

	for _, ref := range []struct{ repo, tag string }{
		{"apps/web", "v1"}, {"apps/web", "v2"}, {"apps/webx", "v1"},
	} {
		meta := &grpcapi.RegistryPushMetadata{Repository: ref.repo, Tag: ref.tag}
		if _, err := a.Push(ctx, &grpcapi.RegistryPushRequest{Metadata: meta, Data: pushEnvelope(t, []byte("layer"))}); err != nil {
			t.Fatalf("Push %s:%s: %v", ref.repo, ref.tag, err)
		}
	}
	// Adds a digest-keyed copy beside alpine:3.20.
	if _, err := reg.PutManifest(ctx, "alpine", "3.20", "application/vnd.oci.image.manifest.v1+json", ociTestManifest()); err != nil {
		t.Fatalf("PutManifest: %v", err)
	}

	rowsOf := func(req *grpcapi.RegistryListRequest) []string {
		t.Helper()
		list, err := a.List(ctx, req)
		if err != nil {
			t.Fatalf("List(%+v): %v", req, err)
		}
		out := make([]string, 0, len(list.Artifacts))
		for _, art := range list.Artifacts {
			if isHex64(art.Tag) {
				t.Errorf("List(%+v) shows the digest-keyed copy %s:%s", req, art.Repository, art.Tag)
			}
			out = append(out, art.Repository+":"+art.Tag)
		}
		return out
	}

	filtered := rowsOf(&grpcapi.RegistryListRequest{Repository: "apps/web"})
	got := map[string]bool{}
	for _, r := range filtered {
		got[r] = true
	}
	if len(filtered) != 2 || !got["apps/web:v1"] || !got["apps/web:v2"] {
		t.Errorf("Repository apps/web rows = %v, want exactly apps/web:v1 and apps/web:v2", filtered)
	}

	page1 := rowsOf(&grpcapi.RegistryListRequest{Limit: 2, Offset: 0})
	page2 := rowsOf(&grpcapi.RegistryListRequest{Limit: 2, Offset: 2})
	if len(page1) != 2 || len(page2) != 2 {
		t.Fatalf("pages = %v and %v, want 2 rows each", page1, page2)
	}
	for _, r1 := range page1 {
		for _, r2 := range page2 {
			if r1 == r2 {
				t.Errorf("row %s is on both pages (%v, %v)", r1, page1, page2)
			}
		}
	}
	if page3 := rowsOf(&grpcapi.RegistryListRequest{Limit: 2, Offset: 4}); len(page3) != 0 {
		t.Errorf("page 3 = %v, want no rows", page3)
	}
}
