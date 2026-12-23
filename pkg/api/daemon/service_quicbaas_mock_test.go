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

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-quicbaas/sdk/go/service"

	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// =============================================================================
// getQuicBaaSClient Tests with MockFactory
// =============================================================================

func TestGetQuicBaaSClient_WithInjectedFactory(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	client, dataDir, err := svc.getQuicBaaSClient()
	if err != nil {
		t.Fatalf("getQuicBaaSClient failed: %v", err)
	}

	if client == nil {
		t.Error("expected non-nil client")
	}

	if dataDir != "/tmp/mock-quicbaas" {
		t.Errorf("expected dataDir '/tmp/mock-quicbaas', got '%s'", dataDir)
	}
}

func TestGetQuicBaaSClient_InjectedFactoryNotStarted(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	// Don't start the factory

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	_, _, err = svc.getQuicBaaSClient()
	if err == nil {
		t.Error("expected error for client not started")
	}

	var dbErr ErrDatabaseNotAvailable
	if !errors.As(err, &dbErr) {
		t.Errorf("expected ErrDatabaseNotAvailable, got %T", err)
	}
}

func TestGetQuicBaaSClient_NoFactoryAndNoApp(t *testing.T) {
	config := DefaultConfig()
	config.App = nil

	svc, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	_, _, err = svc.getQuicBaaSClient()
	if err == nil {
		t.Error("expected error for nil app")
	}

	var dbErr ErrDatabaseNotAvailable
	if !errors.As(err, &dbErr) {
		t.Errorf("expected ErrDatabaseNotAvailable, got %T", err)
	}
}

// =============================================================================
// ListEntityTypes Tests with MockFactory
// =============================================================================

func TestListEntityTypes_Success(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	// Pre-populate mock with data - SetData automatically adds entity types
	mockClient := mockFactory.MockClient()
	mockClient.SetData("users", 1, []byte(`{"name":"alice"}`))
	mockClient.SetData("users", 2, []byte(`{"name":"bob"}`))
	mockClient.SetData("devices", 1, []byte(`{"type":"laptop"}`))
	mockClient.SetData("certificates", 1, []byte(`{"cn":"test"}`))

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	resp, err := svc.ListEntityTypes(ctx, &platformv1.ListEntityTypesRequest{})
	if err != nil {
		t.Fatalf("ListEntityTypes failed: %v", err)
	}

	if resp == nil {
		t.Fatal("expected non-nil response")
	}

	if len(resp.EntityTypes) != 3 {
		t.Errorf("expected 3 entity types, got %d", len(resp.EntityTypes))
	}

	// Check users count
	var usersFound bool
	for _, et := range resp.EntityTypes {
		if et.Name == "users" {
			usersFound = true
			if et.EntityCount != 2 {
				t.Errorf("expected 2 users, got %d", et.EntityCount)
			}
			if et.Status != "active" {
				t.Errorf("expected status 'active', got '%s'", et.Status)
			}
		}
	}
	if !usersFound {
		t.Error("users entity type not found")
	}
}

func TestListEntityTypes_EmptyDatabase(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	resp, err := svc.ListEntityTypes(ctx, &platformv1.ListEntityTypesRequest{})
	if err != nil {
		t.Fatalf("ListEntityTypes failed: %v", err)
	}

	if resp == nil {
		t.Fatal("expected non-nil response")
	}

	if len(resp.EntityTypes) != 0 {
		t.Errorf("expected 0 entity types, got %d", len(resp.EntityTypes))
	}
}

func TestListEntityTypes_ListEntityTypesError(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	// Inject error
	mockClient := mockFactory.MockClient()
	mockClient.ListEntityTypesError = errors.New("database error")

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	_, err = svc.ListEntityTypes(ctx, &platformv1.ListEntityTypesRequest{})
	if err == nil {
		t.Error("expected error from ListEntityTypes")
	}
}

func TestListEntityTypes_ListEntitiesError(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	mockClient := mockFactory.MockClient()
	mockClient.SetEntityTypes([]string{"users"})
	mockClient.ListError = errors.New("list error")

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	resp, err := svc.ListEntityTypes(ctx, &platformv1.ListEntityTypesRequest{})
	if err != nil {
		t.Fatalf("ListEntityTypes should not fail, got: %v", err)
	}

	// Entity type should be returned with error status
	if len(resp.EntityTypes) != 1 {
		t.Errorf("expected 1 entity type, got %d", len(resp.EntityTypes))
	}

	if resp.EntityTypes[0].Status != "error" {
		t.Errorf("expected status 'error', got '%s'", resp.EntityTypes[0].Status)
	}
}

func TestListEntityTypes_NoFactory(t *testing.T) {
	config := DefaultConfig()
	config.App = nil

	svc, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	ctx := context.Background()
	_, err = svc.ListEntityTypes(ctx, &platformv1.ListEntityTypesRequest{})
	if err == nil {
		t.Error("expected error for no factory")
	}
}

func TestListEntityTypes_MultipleTypes(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	mockClient := mockFactory.MockClient()
	mockClient.SetEntityTypes([]string{"type1", "type2", "type3"})

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	resp, err := svc.ListEntityTypes(ctx, &platformv1.ListEntityTypesRequest{})
	if err != nil {
		t.Fatalf("ListEntityTypes failed: %v", err)
	}

	if resp == nil {
		t.Fatal("expected non-nil response")
	}

	if len(resp.EntityTypes) != 3 {
		t.Errorf("expected 3 entity types, got %d", len(resp.EntityTypes))
	}
}

// =============================================================================
// DumpEntityType Tests with MockFactory
// =============================================================================

// mockDumpStream implements the server stream interface for DumpEntityType
type mockDumpStream struct {
	platformv1.PlatformDaemon_DumpEntityTypeServer
	responses []*platformv1.DumpEntityTypeResponse
	ctx       context.Context
	sendErr   error
}

func (m *mockDumpStream) Send(resp *platformv1.DumpEntityTypeResponse) error {
	if m.sendErr != nil {
		return m.sendErr
	}
	m.responses = append(m.responses, resp)
	return nil
}

func (m *mockDumpStream) Context() context.Context {
	return m.ctx
}

func TestDumpEntityType_AllTypes(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	// SetData automatically adds entity types
	mockClient := mockFactory.MockClient()
	mockClient.SetData("users", 1, []byte(`{"name":"alice"}`))
	mockClient.SetData("devices", 1, []byte(`{"type":"laptop"}`))

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	stream := &mockDumpStream{ctx: ctx}
	err = svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{}, stream)
	if err != nil {
		t.Fatalf("DumpEntityType failed: %v", err)
	}

	if len(stream.responses) != 2 {
		t.Errorf("expected 2 responses, got %d", len(stream.responses))
	}
}

func TestDumpEntityType_SpecificType(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	mockClient := mockFactory.MockClient()
	mockClient.SetData("users", 1, []byte(`{"name":"alice"}`))
	mockClient.SetData("users", 2, []byte(`{"name":"bob"}`))
	mockClient.SetData("devices", 1, []byte(`{"type":"laptop"}`))

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	stream := &mockDumpStream{ctx: ctx}
	err = svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{EntityType: "users"}, stream)
	if err != nil {
		t.Fatalf("DumpEntityType failed: %v", err)
	}

	if len(stream.responses) != 2 {
		t.Errorf("expected 2 responses (only users), got %d", len(stream.responses))
	}

	for _, resp := range stream.responses {
		if resp.EntityType != "users" {
			t.Errorf("expected entity type 'users', got '%s'", resp.EntityType)
		}
	}
}

func TestDumpEntityType_EmptyDatabase(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	stream := &mockDumpStream{ctx: ctx}
	err = svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{}, stream)
	if err != nil {
		t.Fatalf("DumpEntityType failed: %v", err)
	}

	if len(stream.responses) != 0 {
		t.Errorf("expected 0 responses, got %d", len(stream.responses))
	}
}

func TestDumpEntityType_SendError(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	mockClient := mockFactory.MockClient()
	mockClient.SetData("users", 1, []byte(`{"name":"alice"}`))

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	stream := &mockDumpStream{
		ctx:     ctx,
		sendErr: errors.New("stream error"),
	}
	err = svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{EntityType: "users"}, stream)
	if err == nil {
		t.Error("expected error from send failure")
	}
}

func TestDumpEntityType_ListError(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	mockClient := mockFactory.MockClient()
	mockClient.SetEntityTypes([]string{"users"})
	mockClient.ListError = errors.New("list error")

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	stream := &mockDumpStream{ctx: ctx}
	err = svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{}, stream)
	if err != nil {
		t.Fatalf("DumpEntityType should not fail on list error, got: %v", err)
	}

	// Should have no responses due to list error
	if len(stream.responses) != 0 {
		t.Errorf("expected 0 responses due to list error, got %d", len(stream.responses))
	}
}

func TestDumpEntityType_NoFactory(t *testing.T) {
	config := DefaultConfig()
	config.App = nil

	svc, err := NewService(config)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	ctx := context.Background()
	stream := &mockDumpStream{ctx: ctx}
	err = svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{}, stream)
	if err == nil {
		t.Error("expected error for no factory")
	}
}

// =============================================================================
// Entity Data Verification
// =============================================================================

func TestDumpEntityType_DataIntegrity(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()
	ctx := context.Background()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	defer mockFactory.Stop(ctx)

	testData := map[string]string{
		"name":  "test-user",
		"email": "test@example.com",
	}
	jsonData, _ := json.Marshal(testData)

	mockClient := mockFactory.MockClient()
	mockClient.SetData("users", 42, jsonData)

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	stream := &mockDumpStream{ctx: ctx}
	err = svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{EntityType: "users"}, stream)
	if err != nil {
		t.Fatalf("DumpEntityType failed: %v", err)
	}

	if len(stream.responses) != 1 {
		t.Fatalf("expected 1 response, got %d", len(stream.responses))
	}

	resp := stream.responses[0]
	if resp.EntityId != 42 {
		t.Errorf("expected entity ID 42, got %d", resp.EntityId)
	}

	var decoded map[string]string
	if err := json.Unmarshal(resp.Data, &decoded); err != nil {
		t.Fatalf("failed to decode response data: %v", err)
	}

	if decoded["name"] != "test-user" {
		t.Errorf("expected name 'test-user', got '%s'", decoded["name"])
	}

	if decoded["email"] != "test@example.com" {
		t.Errorf("expected email 'test@example.com', got '%s'", decoded["email"])
	}
}

// =============================================================================
// WithQuicBaaSFactory Option Tests
// =============================================================================

func TestWithQuicBaaSFactory_SetsFactory(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	if svc.quicbaasFactory != mockFactory {
		t.Error("expected quicbaasFactory to be set")
	}
}

func TestNewService_MultipleOptions(t *testing.T) {
	mockFactory := quicbaas.NewMockFactory()

	config := DefaultConfig()
	svc, err := NewService(config,
		WithQuicBaaSFactory(mockFactory),
		// Can add more options here in the future
	)
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	if svc.quicbaasFactory != mockFactory {
		t.Error("expected quicbaasFactory to be set")
	}
}

// =============================================================================
// Error Path Coverage
// =============================================================================

func TestGetQuicBaaSClient_NilClientFromFactory(t *testing.T) {
	// Create a custom mock factory that returns nil client
	mockFactory := &nilClientMockFactory{}

	config := DefaultConfig()
	svc, err := NewService(config, WithQuicBaaSFactory(mockFactory))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}

	_, _, err = svc.getQuicBaaSClient()
	if err == nil {
		t.Error("expected error for nil client")
	}

	var dbErr ErrDatabaseNotAvailable
	if !errors.As(err, &dbErr) {
		t.Errorf("expected ErrDatabaseNotAvailable, got %T", err)
	}
}

// nilClientMockFactory returns nil from QuicBaaSClient()
type nilClientMockFactory struct {
	quicbaas.MockFactory
}

func (m *nilClientMockFactory) QuicBaaSClient() quicbaas.ClientInterface {
	return nil
}

func (m *nilClientMockFactory) DataDir() string {
	return "/tmp/test"
}

func (m *nilClientMockFactory) IsStarted() bool {
	return true
}

func (m *nilClientMockFactory) IsClosed() bool {
	return false
}

// pagingMockClient serves entity types and entities in pages, which the
// plain MockClient never does. A page token is the index of the next page.
type pagingMockClient struct {
	*quicbaas.MockClient

	// typePages are the pages ListEntityTypes returns, in order.
	typePages [][]string
	// typeTokens, when set, replaces the next-page token after each type page.
	typeTokens []string
	// entityPages are the pages List returns for each entity type.
	entityPages map[string][][]*service.Entity
	// failEntityPage makes List fail on that page index for the entity type.
	failEntityPage map[string]int
}

func pageIndex(token string) int {
	i, err := strconv.Atoi(token)
	if err != nil {
		return 0
	}
	return i
}

func nextPageToken(i, n int) string {
	if i+1 >= n {
		return ""
	}
	return strconv.Itoa(i + 1)
}

func (c *pagingMockClient) ListEntityTypes(_ context.Context, _ int, pageToken string) ([]string, string, int, error) {
	i := pageIndex(pageToken)
	if i >= len(c.typePages) {
		return nil, "", 0, nil
	}
	next := nextPageToken(i, len(c.typePages))
	if c.typeTokens != nil {
		next = c.typeTokens[i]
	}
	return c.typePages[i], next, len(c.typePages[i]), nil
}

func (c *pagingMockClient) List(_ context.Context, entityType string, _ uint64, pageToken string, _ uint64) ([]*service.Entity, string, error) {
	i := pageIndex(pageToken)
	if fail, ok := c.failEntityPage[entityType]; ok && fail == i {
		return nil, "", errors.New("list page failed")
	}
	pages := c.entityPages[entityType]
	if i >= len(pages) {
		return nil, "", nil
	}
	return pages[i], nextPageToken(i, len(pages)), nil
}

// pagingMockFactory hands out a pagingMockClient.
type pagingMockFactory struct {
	*quicbaas.MockFactory
	client *pagingMockClient
}

func (f *pagingMockFactory) QuicBaaSClient() quicbaas.ClientInterface {
	return f.client
}

func newPagingService(t *testing.T, client *pagingMockClient) *Service {
	t.Helper()
	ctx := context.Background()
	mockFactory := quicbaas.NewMockFactory()
	if err := mockFactory.Start(ctx); err != nil {
		t.Fatalf("failed to start mock factory: %v", err)
	}
	t.Cleanup(func() { _ = mockFactory.Stop(ctx) })
	client.MockClient = mockFactory.MockClient()
	svc, err := NewService(DefaultConfig(), WithQuicBaaSFactory(&pagingMockFactory{MockFactory: mockFactory, client: client}))
	if err != nil {
		t.Fatalf("NewService failed: %v", err)
	}
	return svc
}

func entityPage(ids ...uint64) []*service.Entity {
	page := make([]*service.Entity, 0, len(ids))
	for _, id := range ids {
		page = append(page, &service.Entity{ID: id, Data: []byte(`{}`)})
	}
	return page
}

func TestListEntityTypes_AllTypePages(t *testing.T) {
	svc := newPagingService(t, &pagingMockClient{
		typePages: [][]string{{"users", "devices"}, {"zones"}, {"keys"}},
		entityPages: map[string][][]*service.Entity{
			"users": {entityPage(1, 2)},
			"zones": {entityPage(1)},
			"keys":  {entityPage(1), entityPage(2)},
		},
	})

	resp, err := svc.ListEntityTypes(context.Background(), &platformv1.ListEntityTypesRequest{})
	if err != nil {
		t.Fatalf("ListEntityTypes failed: %v", err)
	}
	var names []string
	for _, et := range resp.EntityTypes {
		names = append(names, et.Name)
	}
	want := []string{"users", "devices", "zones", "keys"}
	if len(names) != len(want) {
		t.Fatalf("entity types = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("entity types = %v, want %v", names, want)
		}
	}
	if resp.TotalEntities != 5 {
		t.Errorf("TotalEntities = %d, want 5", resp.TotalEntities)
	}
	if resp.ActiveTypes != 3 {
		t.Errorf("ActiveTypes = %d, want 3", resp.ActiveTypes)
	}
}

func TestDumpEntityType_AllTypePages(t *testing.T) {
	svc := newPagingService(t, &pagingMockClient{
		typePages: [][]string{{"users"}, {"zones"}},
		entityPages: map[string][][]*service.Entity{
			"users": {entityPage(1)},
			"zones": {entityPage(7), entityPage(8)},
		},
	})

	stream := &mockDumpStream{ctx: context.Background()}
	if err := svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{}, stream); err != nil {
		t.Fatalf("DumpEntityType failed: %v", err)
	}
	got := map[string]int{}
	for _, r := range stream.responses {
		got[r.EntityType]++
	}
	if got["users"] != 1 || got["zones"] != 2 || len(stream.responses) != 3 {
		t.Errorf("dumped per type = %v (%d responses), want users:1 zones:2", got, len(stream.responses))
	}
}

func TestListEntityTypes_RepeatedTokenRefused(t *testing.T) {
	svc := newPagingService(t, &pagingMockClient{
		typePages:  [][]string{{"users"}, {"zones"}},
		typeTokens: []string{"1", "1"},
	})

	if _, err := svc.ListEntityTypes(context.Background(), &platformv1.ListEntityTypesRequest{}); err == nil {
		t.Fatal("expected an error for a repeated page token")
	}
	stream := &mockDumpStream{ctx: context.Background()}
	if err := svc.DumpEntityType(&platformv1.DumpEntityTypeRequest{}, stream); err == nil {
		t.Fatal("expected DumpEntityType to refuse a repeated page token")
	}
}

func TestListEntityTypes_LaterCountPageErrorStaysError(t *testing.T) {
	svc := newPagingService(t, &pagingMockClient{
		typePages: [][]string{{"users", "zones"}},
		entityPages: map[string][][]*service.Entity{
			"users": {entityPage(1, 2), entityPage(3)},
			"zones": {entityPage(1)},
		},
		failEntityPage: map[string]int{"users": 1},
	})

	resp, err := svc.ListEntityTypes(context.Background(), &platformv1.ListEntityTypesRequest{})
	if err != nil {
		t.Fatalf("ListEntityTypes failed: %v", err)
	}
	if len(resp.EntityTypes) != 2 {
		t.Fatalf("expected 2 entity types, got %d", len(resp.EntityTypes))
	}
	if got := resp.EntityTypes[0].Status; got != "error" {
		t.Errorf("users status = %q, want error", got)
	}
	if got := resp.EntityTypes[1].Status; got != "active" {
		t.Errorf("zones status = %q, want active", got)
	}
	if resp.ActiveTypes != 1 {
		t.Errorf("ActiveTypes = %d, want 1", resp.ActiveTypes)
	}
}
