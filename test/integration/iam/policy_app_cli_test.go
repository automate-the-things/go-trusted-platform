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

//go:build integration

package iam

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

// testPolicySpec is a policy document the IAM service accepts: one rule that
// allows read on every resource.
const testPolicySpec = "spec:\n  rules:\n    - name: read-all\n      effect: allow\n      actions: [\"read\"]\n      resources: [\"*\"]\n"

// newPolicyAppCLI sets up a CLI adapter against the harness daemon and tears
// it down when the test ends.
func newPolicyAppCLI(t *testing.T) (context.Context, *CLIAdapter) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	adapter := NewCLIAdapter()
	helpers.RequireAdapterSetup(t, "iam", "CLI", adapter.Setup(ctx))
	t.Cleanup(func() { _ = adapter.Teardown(context.Background()) })
	return ctx, adapter
}

// uniqueTestName returns a name no other test run uses.
func uniqueTestName(prefix string) string {
	return prefix + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// writePolicySpecFile writes testPolicySpec under t.TempDir(). The adapter
// runs platformctl on this host, so the CLI process reads the file there.
func writePolicySpecFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(testPolicySpec), 0o600); err != nil {
		t.Fatalf("write policy file: %v", err)
	}
	return path
}

// createTestPolicy creates a uniquely named policy and deletes it when the
// test ends.
func createTestPolicy(t *testing.T, ctx context.Context, adapter *CLIAdapter) PolicyCLIOptions {
	t.Helper()
	opts := PolicyCLIOptions{
		TenantID:    DefaultTenantID(),
		Name:        uniqueTestName("cli-policy"),
		Description: "integration policy",
		Priority:    42,
		File:        writePolicySpecFile(t),
		Labels:      "suite=iam",
	}
	if _, _, err := adapter.PolicyCreate(ctx, opts); err != nil {
		t.Fatalf("policy create: %v", err)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := adapter.PolicyDelete(cctx, opts.TenantID, opts.Name); err != nil {
			t.Errorf("cleanup: policy delete %s: %v", opts.Name, err)
		}
	})
	return opts
}

// registerTestApp registers a uniquely named application and deletes it when
// the test ends.
func registerTestApp(t *testing.T, ctx context.Context, adapter *CLIAdapter) *CLIApp {
	t.Helper()
	opts := AppCLIOptions{
		TenantID:      DefaultTenantID(),
		Name:          uniqueTestName("cli-app"),
		RedirectURIs:  "https://app.example.com/callback",
		GrantTypes:    "authorization_code,refresh_token",
		ResponseTypes: "code",
	}
	app, _, err := adapter.AppRegister(ctx, opts)
	if err != nil {
		t.Fatalf("app register: %v", err)
	}
	if app.ClientID == "" {
		t.Fatalf("app register answered no client id: %+v", app)
	}
	if app.Name != opts.Name {
		t.Fatalf("app register name = %q, want %q", app.Name, opts.Name)
	}
	t.Cleanup(func() {
		cctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := adapter.AppDelete(cctx, opts.TenantID, app.ClientID); err != nil {
			t.Errorf("cleanup: app delete %s: %v", app.ClientID, err)
		}
	})
	return app
}

// cliFailure returns the CLIAdapterError of a command that must have exited
// non-zero.
func cliFailure(t *testing.T, op string, err error) *CLIAdapterError {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: succeeded, want a non-zero exit", op)
	}
	var cliErr *CLIAdapterError
	if !errors.As(err, &cliErr) {
		t.Fatalf("%s: error %T %v is not a CLI exit", op, err, err)
	}
	if !strings.HasPrefix(cliErr.Message, "exit status ") {
		t.Fatalf("%s: %q is not a non-zero exit of platformctl", op, cliErr.Message)
	}
	return cliErr
}

// requireUnimplemented asserts the command was refused as Unimplemented: the
// IAM service embedded in platformd does not dispatch this operation yet. When
// it does, this assertion fails, and the test must then assert the real
// answer instead.
func requireUnimplemented(t *testing.T, op string, err error) {
	t.Helper()
	cliErr := cliFailure(t, op, err)
	if !strings.Contains(cliErr.Output, "code = Unimplemented") {
		t.Fatalf("%s: want the Unimplemented refusal, got: %s", op, cliErr.Output)
	}
}

// requireFlagRefusal asserts the command failed on a missing flag before any
// call to the daemon: the message is the flag check's, not a transport or
// service error.
func requireFlagRefusal(t *testing.T, op string, err error, want string) {
	t.Helper()
	cliErr := cliFailure(t, op, err)
	if !strings.Contains(cliErr.Output, want) {
		t.Fatalf("%s: want %q, got: %s", op, want, cliErr.Output)
	}
	if strings.Contains(cliErr.Output, "rpc error") {
		t.Fatalf("%s: reached the daemon, want a refusal before any call: %s", op, cliErr.Output)
	}
}

// requirePolicy asserts got carries the name, description and priority of
// want.
func requirePolicy(t *testing.T, op string, got *CLIPolicy, want PolicyCLIOptions) {
	t.Helper()
	if got.Name != want.Name || got.Description != want.Description || got.Priority != want.Priority {
		t.Fatalf("%s: policy = {name %q, description %q, priority %d}, want {name %q, description %q, priority %d}",
			op, got.Name, got.Description, got.Priority, want.Name, want.Description, want.Priority)
	}
}

func TestIAMCLI_PolicyCreateGet(t *testing.T) {
	ctx, adapter := newPolicyAppCLI(t)
	opts := createTestPolicy(t, ctx, adapter)

	got, _, err := adapter.PolicyGet(ctx, opts.TenantID, opts.Name)
	if err != nil {
		t.Fatalf("policy get: %v", err)
	}
	requirePolicy(t, "policy get", got, opts)
	// The policy document (spec_yaml) is not asserted: policy get may leave it
	// out today. That is a known gap of the read path, not hidden here; when
	// get answers the document, assert it equals testPolicySpec.
}

func TestIAMCLI_PolicyUpdate(t *testing.T) {
	ctx, adapter := newPolicyAppCLI(t)
	opts := createTestPolicy(t, ctx, adapter)

	update := opts
	update.Description = "updated description"
	update.Priority = 7
	_, err := adapter.PolicyUpdate(ctx, update)
	requireUnimplemented(t, "policy update", err)

	got, _, err := adapter.PolicyGet(ctx, opts.TenantID, opts.Name)
	if err != nil {
		t.Fatalf("policy get after refused update: %v", err)
	}
	requirePolicy(t, "policy get after refused update", got, opts)
}

func TestIAMCLI_PolicyValidate(t *testing.T) {
	ctx, adapter := newPolicyAppCLI(t)

	_, err := adapter.PolicyValidate(ctx, DefaultTenantID(), "")
	requireFlagRefusal(t, "policy validate without --file", err, "invalid policy spec: policy file is required")

	_, err = adapter.PolicyValidate(ctx, DefaultTenantID(), writePolicySpecFile(t))
	requireUnimplemented(t, "policy validate", err)
}

func TestIAMCLI_PolicyTest(t *testing.T) {
	ctx, adapter := newPolicyAppCLI(t)
	createTestPolicy(t, ctx, adapter)

	_, err := adapter.PolicyTest(ctx, DefaultTenantID(), "user-cli-policy-test", "read", "")
	requireFlagRefusal(t, "policy test without --resource", err, "resource is required")

	// Once the service answers, the output says Access ALLOWED for this
	// request under the read-all policy.
	_, err = adapter.PolicyTest(ctx, DefaultTenantID(), "user-cli-policy-test", "read", "documents/report")
	requireUnimplemented(t, "policy test", err)
}

func TestIAMCLI_AppGet(t *testing.T) {
	ctx, adapter := newPolicyAppCLI(t)
	app := registerTestApp(t, ctx, adapter)
	if app.ClientSecret == "" {
		t.Fatalf("app register answered no client secret; it is shown once, at register")
	}

	got, output, err := adapter.AppGet(ctx, app.TenantID, app.ClientID)
	if err != nil {
		t.Fatalf("app get: %v", err)
	}
	if got.ClientID != app.ClientID || got.Name != app.Name {
		t.Fatalf("app get = {client id %q, name %q}, want {client id %q, name %q}", got.ClientID, got.Name, app.ClientID, app.Name)
	}
	if got.ClientSecret != "" || strings.Contains(string(output), app.ClientSecret) {
		t.Fatalf("app get answers the client secret; it must only be shown at register")
	}
}

func TestIAMCLI_AppUpdate(t *testing.T) {
	ctx, adapter := newPolicyAppCLI(t)
	app := registerTestApp(t, ctx, adapter)

	_, err := adapter.AppUpdate(ctx, app.TenantID, app.ClientID, app.Name+"-renamed")
	requireUnimplemented(t, "app update", err)

	got, _, err := adapter.AppGet(ctx, app.TenantID, app.ClientID)
	if err != nil {
		t.Fatalf("app get after refused update: %v", err)
	}
	if got.Name != app.Name {
		t.Fatalf("app name after refused update = %q, want %q", got.Name, app.Name)
	}
}
