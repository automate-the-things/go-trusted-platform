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
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// storedSession marshals session into client the way SessionManager.Store
// would, bypassing the cache so Get must read storage.
func storedSession(t *testing.T, client *mockQuicBaaSClient, session *RegistrySession) {
	t.Helper()
	data, err := json.Marshal(session)
	if err != nil {
		t.Fatalf("marshal session: %v", err)
	}
	client.data[sessionEntityType+":"+session.SessionID] = data
}

func TestSessionManager964_GetReadsStorage(t *testing.T) {
	ctx := context.Background()
	now := time.Now()

	t.Run("valid stored session is returned and cached", func(t *testing.T) {
		client := newMockQuicBaaSClient()
		m := NewSessionManager(client, time.Hour)
		storedSession(t, client, &RegistrySession{SessionID: "s1", ClientID: "c1", ValidFrom: now.Add(-time.Minute), ValidUntil: now.Add(time.Hour)})
		got, err := m.Get(ctx, "s1")
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		if got.ClientID != "c1" {
			t.Errorf("ClientID = %q, want c1", got.ClientID)
		}
		if _, ok := m.cache.Load("s1"); !ok {
			t.Error("session read from storage was not cached")
		}
	})
	t.Run("expired stored session is deleted", func(t *testing.T) {
		client := newMockQuicBaaSClient()
		m := NewSessionManager(client, time.Hour)
		storedSession(t, client, &RegistrySession{SessionID: "s2", ValidFrom: now.Add(-2 * time.Hour), ValidUntil: now.Add(-time.Hour)})
		if _, err := m.Get(ctx, "s2"); !errors.As(err, &ErrSessionExpired{}) {
			t.Fatalf("Get error = %v, want ErrSessionExpired", err)
		}
		if _, ok := client.data[sessionEntityType+":s2"]; ok {
			t.Error("expired session was left in storage")
		}
	})
	t.Run("expired cached session falls through to storage", func(t *testing.T) {
		client := newMockQuicBaaSClient()
		m := NewSessionManager(client, time.Hour)
		m.cache.Store("s3", &RegistrySession{SessionID: "s3", ValidFrom: now.Add(-2 * time.Hour), ValidUntil: now.Add(-time.Hour)})
		if _, err := m.Get(ctx, "s3"); !errors.As(err, &ErrSessionNotFound{}) {
			t.Fatalf("Get error = %v, want ErrSessionNotFound", err)
		}
		if _, ok := m.cache.Load("s3"); ok {
			t.Error("expired session was left in the cache")
		}
	})
	t.Run("corrupt stored session is a storage error", func(t *testing.T) {
		client := newMockQuicBaaSClient()
		m := NewSessionManager(client, time.Hour)
		client.data[sessionEntityType+":s4"] = []byte("{not json")
		var storageErr ErrStorageError
		if _, err := m.Get(ctx, "s4"); !errors.As(err, &storageErr) || storageErr.Operation != "unmarshal_session" {
			t.Fatalf("Get error = %v, want ErrStorageError unmarshal_session", err)
		}
	})
	t.Run("storage failure is a storage error", func(t *testing.T) {
		client := newMockQuicBaaSClient()
		client.getErr = errors.New("unreachable")
		m := NewSessionManager(client, time.Hour)
		var storageErr ErrStorageError
		if _, err := m.Get(ctx, "s5"); !errors.As(err, &storageErr) || storageErr.Operation != "get_session" {
			t.Fatalf("Get error = %v, want ErrStorageError get_session", err)
		}
	})
}

func TestSessionManager964_InputValidation(t *testing.T) {
	m := NewSessionManager(newMockQuicBaaSClient(), time.Hour)
	var nilCtx context.Context
	ctx := context.Background()
	tests := []struct {
		name string
		call func() error
		want error
	}{
		{"Get nil context", func() error { _, err := m.Get(nilCtx, "s"); return err }, ErrNilContext{Operation: "SessionManager.Get"}},
		{"Get empty ID", func() error { _, err := m.Get(ctx, ""); return err }, ErrInvalidSession{Reason: "session ID is empty"}},
		{"Delete nil context", func() error { return m.Delete(nilCtx, "s") }, ErrNilContext{Operation: "SessionManager.Delete"}},
		{"Delete empty ID", func() error { return m.Delete(ctx, "") }, ErrInvalidSession{Reason: "session ID is empty"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.call(); !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestSessionManager964_InvalidateRemovesTheSession(t *testing.T) {
	ctx := context.Background()
	client := newMockQuicBaaSClient()
	m := NewSessionManager(client, time.Hour)
	session := &RegistrySession{SessionID: "s1", ClientID: "c1", ValidFrom: time.Now().Add(-time.Minute), ValidUntil: time.Now().Add(time.Hour)}
	if err := m.Store(ctx, session); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := m.Invalidate(ctx, "s1"); err != nil {
		t.Fatalf("Invalidate: %v", err)
	}
	if _, err := m.Get(ctx, "s1"); !errors.As(err, &ErrSessionNotFound{}) {
		t.Fatalf("Get after Invalidate error = %v, want ErrSessionNotFound", err)
	}

	client.delErr = errors.New("unreachable")
	var storageErr ErrStorageError
	if err := m.Invalidate(ctx, "s1"); !errors.As(err, &storageErr) || storageErr.Operation != "delete_session" {
		t.Fatalf("Invalidate error = %v, want ErrStorageError delete_session", err)
	}
}
