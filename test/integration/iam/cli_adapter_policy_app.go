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
	"encoding/json"
	"strconv"
)

// CLIPolicy is the JSON form `iam policy create|get|update --output json`
// prints.
type CLIPolicy struct {
	Name        string            `json:"name"`
	TenantID    string            `json:"tenant_id"`
	Description string            `json:"description,omitempty"`
	Priority    int32             `json:"priority"`
	SpecYAML    []byte            `json:"spec_yaml,omitempty"`
	Labels      map[string]string `json:"labels,omitempty"`
}

// CLIApp is the JSON form `iam app register|get|update --output json`
// prints.
type CLIApp struct {
	ClientID       string   `json:"client_id"`
	ClientSecret   string   `json:"client_secret,omitempty"`
	Name           string   `json:"name"`
	TenantID       string   `json:"tenant_id"`
	RedirectURIs   []string `json:"redirect_uris,omitempty"`
	GrantTypes     []string `json:"grant_types,omitempty"`
	ResponseTypes  []string `json:"response_types,omitempty"`
	ResourcePrefix string   `json:"resource_prefix,omitempty"`
}

// PolicyCLIOptions are the flags of `iam policy create` and `iam policy
// update`. File is a path the CLI process reads: the adapter runs platformctl
// on this host, so a file under t.TempDir() is readable by it.
type PolicyCLIOptions struct {
	TenantID    string
	Name        string
	Description string
	Priority    int32
	File        string
	Labels      string
}

func (o PolicyCLIOptions) args(verb string) []string {
	args := []string{"iam", "policy", verb, "--tenant", o.TenantID, "--name", o.Name}
	if o.Description != "" {
		args = append(args, "--description", o.Description)
	}
	if o.Priority != 0 {
		args = append(args, "--priority", strconv.Itoa(int(o.Priority)))
	}
	if o.File != "" {
		args = append(args, "--file", o.File)
	}
	if o.Labels != "" {
		args = append(args, "--labels", o.Labels)
	}
	return args
}

// AppCLIOptions are the flags of `iam app register`.
type AppCLIOptions struct {
	TenantID       string
	Name           string
	RedirectURIs   string
	GrantTypes     string
	ResponseTypes  string
	ResourcePrefix string
}

// parseCLIJSON decodes output into v; a parse failure is a CLIAdapterError.
func parseCLIJSON(op string, output []byte, v any) error {
	if err := json.Unmarshal(output, v); err != nil {
		return &CLIAdapterError{Operation: op, Message: "failed to parse response: " + err.Error(), Output: string(output)}
	}
	return nil
}

// PolicyCreate runs `iam policy create --output json`.
func (a *CLIAdapter) PolicyCreate(ctx context.Context, opts PolicyCLIOptions) (*CLIPolicy, []byte, error) {
	output, err := a.runCommand(ctx, append(opts.args("create"), "--output", "json")...)
	if err != nil {
		return nil, output, err
	}
	var p CLIPolicy
	if err := parseCLIJSON("PolicyCreate", output, &p); err != nil {
		return nil, output, err
	}
	return &p, output, nil
}

// PolicyGet runs `iam policy get <tenant> <name> --output json`.
func (a *CLIAdapter) PolicyGet(ctx context.Context, tenantID, name string) (*CLIPolicy, []byte, error) {
	output, err := a.runCommand(ctx, "iam", "policy", "get", tenantID, name, "--output", "json")
	if err != nil {
		return nil, output, err
	}
	var p CLIPolicy
	if err := parseCLIJSON("PolicyGet", output, &p); err != nil {
		return nil, output, err
	}
	return &p, output, nil
}

// PolicyUpdate runs `iam policy update` with the flags of create.
func (a *CLIAdapter) PolicyUpdate(ctx context.Context, opts PolicyCLIOptions) ([]byte, error) {
	return a.runCommand(ctx, append(opts.args("update"), "--output", "json")...)
}

// PolicyDelete runs `iam policy delete <tenant> <name>`.
func (a *CLIAdapter) PolicyDelete(ctx context.Context, tenantID, name string) ([]byte, error) {
	return a.runCommand(ctx, "iam", "policy", "delete", tenantID, name)
}

// PolicyValidate runs `iam policy validate --tenant --file`; an empty
// tenant or file leaves its flag out.
func (a *CLIAdapter) PolicyValidate(ctx context.Context, tenantID, file string) ([]byte, error) {
	args := []string{"iam", "policy", "validate"}
	if tenantID != "" {
		args = append(args, "--tenant", tenantID)
	}
	if file != "" {
		args = append(args, "--file", file)
	}
	return a.runCommand(ctx, args...)
}

// PolicyTest runs `iam policy test --tenant --subject --action --resource`
// in table form, which prints Access ALLOWED or Access DENIED; an empty
// value leaves its flag out.
func (a *CLIAdapter) PolicyTest(ctx context.Context, tenantID, subject, action, resource string) ([]byte, error) {
	args := []string{"iam", "policy", "test"}
	for _, f := range [][2]string{{"--tenant", tenantID}, {"--subject", subject}, {"--action", action}, {"--resource", resource}} {
		if f[1] != "" {
			args = append(args, f[0], f[1])
		}
	}
	return a.runCommand(ctx, args...)
}

// AppRegister runs `iam app register --output json`.
func (a *CLIAdapter) AppRegister(ctx context.Context, opts AppCLIOptions) (*CLIApp, []byte, error) {
	args := []string{"iam", "app", "register", "--tenant", opts.TenantID, "--name", opts.Name, "--output", "json"}
	for _, f := range [][2]string{
		{"--redirect-uris", opts.RedirectURIs},
		{"--grant-types", opts.GrantTypes},
		{"--response-types", opts.ResponseTypes},
		{"--resource-prefix", opts.ResourcePrefix},
	} {
		if f[1] != "" {
			args = append(args, f[0], f[1])
		}
	}
	output, err := a.runCommand(ctx, args...)
	if err != nil {
		return nil, output, err
	}
	var app CLIApp
	if err := parseCLIJSON("AppRegister", output, &app); err != nil {
		return nil, output, err
	}
	return &app, output, nil
}

// AppGet runs `iam app get <tenant> <client-id> --output json`.
func (a *CLIAdapter) AppGet(ctx context.Context, tenantID, clientID string) (*CLIApp, []byte, error) {
	output, err := a.runCommand(ctx, "iam", "app", "get", tenantID, clientID, "--output", "json")
	if err != nil {
		return nil, output, err
	}
	var app CLIApp
	if err := parseCLIJSON("AppGet", output, &app); err != nil {
		return nil, output, err
	}
	return &app, output, nil
}

// AppUpdate runs `iam app update --tenant --client-id --name`.
func (a *CLIAdapter) AppUpdate(ctx context.Context, tenantID, clientID, name string) ([]byte, error) {
	return a.runCommand(ctx, "iam", "app", "update", "--tenant", tenantID, "--client-id", clientID, "--name", name, "--output", "json")
}

// AppDelete runs `iam app delete <tenant> <client-id>`.
func (a *CLIAdapter) AppDelete(ctx context.Context, tenantID, clientID string) ([]byte, error) {
	return a.runCommand(ctx, "iam", "app", "delete", tenantID, clientID)
}
