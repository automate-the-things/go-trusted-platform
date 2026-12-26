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

package mcp

import (
	"context"
	"errors"
	"testing"

	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestDaemonToolExecution(t *testing.T) {
	ctx := context.Background()
	log := newTestLogger()

	t.Run("executeDaemonStatus success", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)

		result, err := registry.ExecuteTool(ctx, "platform_daemon_status", map[string]interface{}{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil {
			t.Fatal("result should not be nil")
		}
	})

	t.Run("executeDaemonStatus service error", func(t *testing.T) {
		svc := newMockServiceProvider()
		svc.daemonStatusFunc = func(ctx context.Context) (interface{}, error) {
			return nil, ErrMockServiceError
		}
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_status", map[string]interface{}{})
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("executeDaemonVersion success", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)

		result, err := registry.ExecuteTool(ctx, "platform_daemon_version", map[string]interface{}{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil {
			t.Fatal("result should not be nil")
		}
	})

	t.Run("executeDaemonVersion service error", func(t *testing.T) {
		svc := newMockServiceProvider()
		svc.daemonVersionFunc = func(ctx context.Context) (interface{}, error) {
			return nil, ErrMockServiceError
		}
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_version", map[string]interface{}{})
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("executeDaemonListServices success", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)

		result, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil {
			t.Fatal("result should not be nil")
		}
	})

	t.Run("executeDaemonListServices passes its filter", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{
			"types":    []interface{}{"tpm", "dns"},
			"statuses": []interface{}{"running"},
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got := svc.daemonListServicesTypes; len(got) != 2 || got[0] != "tpm" || got[1] != "dns" {
			t.Errorf("types = %v, want [tpm dns]", got)
		}
		if got := svc.daemonListServicesStatuses; len(got) != 1 || got[0] != "running" {
			t.Errorf("statuses = %v, want [running]", got)
		}
	})

	t.Run("executeDaemonListServices refuses a malformed filter", func(t *testing.T) {
		cases := map[string]interface{}{
			"not an array":     "tpm",
			"a number item":    []interface{}{"tpm", float64(1)},
			"an empty item":    []interface{}{"tpm", ""},
			"an object":        map[string]interface{}{"tpm": true},
			"an empty Go item": []string{""},
			"a null":           nil,
			"a nil []string":   []string(nil),
			"a nil []any":      []interface{}(nil),
		}
		for _, key := range []string{"types", "statuses"} {
			for name, arg := range cases {
				t.Run(key+" "+name, func(t *testing.T) {
					svc := newMockServiceProvider()
					svc.daemonListServicesFunc = func(context.Context) (interface{}, error) {
						t.Fatal("a malformed filter reached the service")
						return nil, nil
					}
					registry := NewToolRegistry(svc, log)

					_, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{key: arg})
					if status.Code(err) != codes.InvalidArgument {
						t.Fatalf("code = %v (%v), want InvalidArgument", status.Code(err), err)
					}
				})
			}
		}
	})

	t.Run("executeDaemonListServices lists every service for an empty array", func(t *testing.T) {
		for _, key := range []string{"types", "statuses"} {
			for name, arg := range map[string]interface{}{"[]string": []string{}, "[]any": []interface{}{}} {
				t.Run(key+" "+name, func(t *testing.T) {
					svc := newMockServiceProvider()
					calls := 0
					svc.daemonListServicesFunc = func(context.Context) (interface{}, error) {
						calls++
						return map[string]interface{}{"services": []interface{}{}}, nil
					}
					registry := NewToolRegistry(svc, log)

					if _, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{key: arg}); err != nil {
						t.Fatalf("unexpected error: %v", err)
					}
					if calls != 1 {
						t.Fatalf("unfiltered list calls = %d, want 1", calls)
					}
				})
			}
		}
	})

	t.Run("executeDaemonListServices service error", func(t *testing.T) {
		svc := newMockServiceProvider()
		svc.daemonListServicesFunc = func(ctx context.Context) (interface{}, error) {
			return nil, ErrMockServiceError
		}
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{})
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("executeDaemonGetService success", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)

		result, err := registry.ExecuteTool(ctx, "platform_daemon_get_service", map[string]interface{}{
			"name": "ca",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil {
			t.Fatal("result should not be nil")
		}
	})

	t.Run("executeDaemonGetService missing name", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_get_service", map[string]interface{}{})
		if err == nil {
			t.Fatal("expected error for missing name")
		}
		if _, ok := err.(ErrDaemonServiceNameRequired); !ok {
			t.Fatalf("expected ErrDaemonServiceNameRequired, got %T: %v", err, err)
		}
	})

	t.Run("executeDaemonGetService service error", func(t *testing.T) {
		svc := newMockServiceProvider()
		svc.daemonGetServiceFunc = func(ctx context.Context, name string) (interface{}, error) {
			return nil, ErrMockServiceError
		}
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_get_service", map[string]interface{}{
			"name": "ca",
		})
		if err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("executeDaemonListProtocols success", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)

		result, err := registry.ExecuteTool(ctx, "platform_daemon_list_protocols", map[string]interface{}{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil {
			t.Fatal("result should not be nil")
		}
	})

	t.Run("executeDaemonListProtocols service error", func(t *testing.T) {
		svc := newMockServiceProvider()
		svc.daemonListProtocolsFunc = func(ctx context.Context) (interface{}, error) {
			return nil, ErrMockServiceError
		}
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_list_protocols", map[string]interface{}{})
		if err == nil {
			t.Fatal("expected error")
		}
	})
}

// unfilteringProvider is a ServiceProvider written before the list filter:
// it has DaemonListServices(ctx) and no DaemonListServicesFiltered.
type unfilteringProvider struct {
	ServiceProvider
}

// TestDaemonListServices_OptionalFilterer requires ServiceProvider to keep
// DaemonListServices(ctx), so an existing provider still implements it; an
// unfiltered call to use it; and a filtered call to a provider that cannot
// filter to be refused as Unimplemented, never answered with every service
// (#3463).
func TestDaemonListServices_OptionalFilterer(t *testing.T) {
	ctx := context.Background()
	log := newTestLogger()
	var _ ServiceProvider = unfilteringProvider{}
	if _, ok := interface{}(unfilteringProvider{}).(daemonServiceListFilterer); ok {
		t.Fatal("unfilteringProvider must not implement daemonServiceListFilterer")
	}

	t.Run("an unfiltered call lists through DaemonListServices", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(svc, log)
		if _, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if svc.daemonListServicesCalls != 1 || svc.daemonListServicesTypes != nil || svc.daemonListServicesStatuses != nil {
			t.Fatalf("calls = %d, filter = %v %v; want one unfiltered call",
				svc.daemonListServicesCalls, svc.daemonListServicesTypes, svc.daemonListServicesStatuses)
		}
	})

	t.Run("a provider that cannot filter lists unfiltered", func(t *testing.T) {
		svc := newMockServiceProvider()
		registry := NewToolRegistry(unfilteringProvider{svc}, log)
		if _, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if svc.daemonListServicesCalls != 1 {
			t.Fatalf("calls = %d, want 1", svc.daemonListServicesCalls)
		}
	})

	for _, key := range []string{"types", "statuses"} {
		t.Run("a provider that cannot filter refuses "+key, func(t *testing.T) {
			svc := newMockServiceProvider()
			registry := NewToolRegistry(unfilteringProvider{svc}, log)
			_, err := registry.ExecuteTool(ctx, "platform_daemon_list_services", map[string]interface{}{
				key: []interface{}{"tpm"},
			})
			if status.Code(err) != codes.Unimplemented {
				t.Fatalf("code = %v (%v), want Unimplemented", status.Code(err), err)
			}
			if svc.daemonListServicesCalls != 0 {
				t.Fatalf("calls = %d, want none: a refused filter lists nothing", svc.daemonListServicesCalls)
			}
		})
	}
}

// TestDaemonGetConfigTool checks that platform_daemon_get_config passes
// the section argument to the provider and returns its result (#1689).
func TestDaemonGetConfigTool(t *testing.T) {
	ctx := context.Background()
	log := newTestLogger()

	t.Run("passes the section", func(t *testing.T) {
		svc := newMockServiceProvider()
		var got string
		svc.daemonGetConfigFunc = func(ctx context.Context, section string) (interface{}, error) {
			got = section
			return map[string]interface{}{"section": section}, nil
		}
		registry := NewToolRegistry(svc, log)

		result, err := registry.ExecuteTool(ctx, "platform_daemon_get_config", map[string]interface{}{
			"section": "daemon",
		})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil {
			t.Fatal("result should not be nil")
		}
		if got != "daemon" {
			t.Fatalf("section = %q, want %q", got, "daemon")
		}
	})

	t.Run("empty section asks for every section", func(t *testing.T) {
		svc := newMockServiceProvider()
		got := "unset"
		svc.daemonGetConfigFunc = func(ctx context.Context, section string) (interface{}, error) {
			got = section
			return map[string]interface{}{}, nil
		}
		registry := NewToolRegistry(svc, log)

		if _, err := registry.ExecuteTool(ctx, "platform_daemon_get_config", map[string]interface{}{}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got != "" {
			t.Fatalf("section = %q, want empty", got)
		}
	})

	t.Run("service error", func(t *testing.T) {
		svc := newMockServiceProvider()
		svc.daemonGetConfigFunc = func(ctx context.Context, section string) (interface{}, error) {
			return nil, ErrMockServiceError
		}
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_get_config", map[string]interface{}{})
		if !errors.Is(err, ErrMockServiceError) {
			t.Fatalf("err = %v, want ErrMockServiceError", err)
		}
	})

	t.Run("registered", func(t *testing.T) {
		registry := NewToolRegistry(newMockServiceProvider(), log)
		if !hasDaemonTool(registry, "platform_daemon_get_config") {
			t.Fatal("platform_daemon_get_config is not registered")
		}
	})

	t.Run("scope matches gRPC", func(t *testing.T) {
		assertDaemonConfigScope(t, "platform_daemon_get_config")
	})
}

// TestDaemonReloadConfigTool checks that platform_daemon_reload_config
// calls the provider and returns its result (#1689).
func TestDaemonReloadConfigTool(t *testing.T) {
	ctx := context.Background()
	log := newTestLogger()

	t.Run("success", func(t *testing.T) {
		svc := newMockServiceProvider()
		called := false
		svc.daemonReloadConfigFunc = func(ctx context.Context) (interface{}, error) {
			called = true
			return map[string]interface{}{"success": true}, nil
		}
		registry := NewToolRegistry(svc, log)

		result, err := registry.ExecuteTool(ctx, "platform_daemon_reload_config", map[string]interface{}{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result == nil {
			t.Fatal("result should not be nil")
		}
		if !called {
			t.Fatal("DaemonReloadConfig was not called")
		}
	})

	t.Run("service error", func(t *testing.T) {
		svc := newMockServiceProvider()
		svc.daemonReloadConfigFunc = func(ctx context.Context) (interface{}, error) {
			return nil, ErrMockServiceError
		}
		registry := NewToolRegistry(svc, log)

		_, err := registry.ExecuteTool(ctx, "platform_daemon_reload_config", map[string]interface{}{})
		if !errors.Is(err, ErrMockServiceError) {
			t.Fatalf("err = %v, want ErrMockServiceError", err)
		}
	})

	t.Run("registered", func(t *testing.T) {
		registry := NewToolRegistry(newMockServiceProvider(), log)
		if !hasDaemonTool(registry, "platform_daemon_reload_config") {
			t.Fatal("platform_daemon_reload_config is not registered")
		}
	})

	t.Run("scope matches gRPC", func(t *testing.T) {
		assertDaemonConfigScope(t, "platform_daemon_reload_config")
	})
}

// hasDaemonTool reports whether the registry lists a tool by name.
func hasDaemonTool(r *ToolRegistry, name string) bool {
	for _, tool := range r.ListTools() {
		if tool.Name == name {
			return true
		}
	}
	return false
}

// daemonConfigGRPCTwins maps each daemon config tool to the gRPC method
// whose scope it carries.
var daemonConfigGRPCTwins = map[string]string{
	"platform_daemon_get_config":    "/platform.v1.PlatformDaemon/GetConfig",
	"platform_daemon_reload_config": "/platform.v1.PlatformDaemon/ReloadConfig",
}

// assertDaemonConfigScope checks that the MCP tool needs the scope its gRPC
// twin needs.
func assertDaemonConfigScope(t *testing.T, tool string) {
	t.Helper()
	want := grpcapi.ScopeForMethod(daemonConfigGRPCTwins[tool])
	if want == "" {
		t.Fatalf("gRPC twin of %s has no scope", tool)
	}
	got, ok := declaredToolPermissions(PlatformTools{})[tool]
	if !ok {
		t.Fatalf("MCP %s is not classified", tool)
	}
	if got != want {
		t.Fatalf("MCP %s scope = %q, want %q", tool, got, want)
	}
}

func TestErrDaemonServiceNameRequired(t *testing.T) {
	err := ErrDaemonServiceNameRequired{}
	expected := "service name is required"
	if err.Error() != expected {
		t.Errorf("expected %q, got %q", expected, err.Error())
	}
}
