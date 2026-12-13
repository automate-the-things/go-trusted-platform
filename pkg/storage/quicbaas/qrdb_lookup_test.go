//go:build codec_json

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
	"errors"
	"testing"

	dnsdao "github.com/jeremyhahn/go-trusted-platform/pkg/dns/dao"
	dnsentities "github.com/jeremyhahn/go-trusted-platform/pkg/dns/entities"
)

var _ dnsdao.ZoneDAO = (*QRDBZoneDAO)(nil)

func TestQRDBZoneDAO_GetByName_OnDataStore(t *testing.T) {
	ctx := context.Background()
	store := newCountingKVStore()
	dao, err := NewQRDBZoneDAO(store)
	if err != nil {
		t.Fatalf("NewQRDBZoneDAO: %v", err)
	}
	for i, name := range []string{"example.com.", "example.org."} {
		if err := dao.Save(ctx, &dnsentities.Zone{ID: uint64(i + 1), Name: name}); err != nil {
			t.Fatalf("Save zone %s: %v", name, err)
		}
	}
	if _, ok := store.data["Zone/2"]; !ok {
		t.Fatalf("expected qrdb key Zone/2, have %d keys", len(store.data))
	}
	got, err := dao.GetByName(ctx, "example.org.")
	if err != nil || got.ID != 2 {
		t.Fatalf("GetByName(example.org.) = %+v, %v; want ID 2", got, err)
	}
	_, err = dao.GetByName(ctx, "missing.test.")
	var nf ErrNotFoundByIndex
	if !errors.As(err, &nf) || nf.IndexField != "Name" || nf.EntityType != entityTypeZone {
		t.Fatalf("GetByName(missing) err = %v, want ErrNotFoundByIndex on Name", err)
	}
}

func TestNewQRDBLookupDAOs_RefuseNilStore(t *testing.T) {
	if _, err := NewQRDBInvitationDAO(nil); err == nil {
		t.Fatal("NewQRDBInvitationDAO(nil) accepted, want error")
	}
	if _, err := NewQRDBZoneDAO(nil); err == nil {
		t.Fatal("NewQRDBZoneDAO(nil) accepted, want error")
	}
}
