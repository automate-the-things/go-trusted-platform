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

package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// TestParseArgsRequiresDeployer: the agent serves named deployers only, so
// -deployer is required; it is repeatable and takes comma-separated names.
func TestParseArgsRequiresDeployer(t *testing.T) {
	base := []string{"-cert=a.crt", "-key=a.key", "-client-ca=ca.pem"}

	for _, extra := range [][]string{nil, {"-deployer="}, {"-deployer= , "}} {
		_, err := parseArgs(append(slices.Clone(base), extra...), io.Discard)
		if !errors.Is(err, errUsage) {
			t.Fatalf("parseArgs(%q) error = %v, want errUsage", extra, err)
		}
	}

	c, err := parseArgs(append(slices.Clone(base),
		"-deployer=ops.example, ci.example", "-deployer=backup.example"), io.Discard)
	if err != nil {
		t.Fatalf("parseArgs: %v", err)
	}
	want := []string{"ops.example", "ci.example", "backup.example"}
	if !slices.Equal(c.deployers, want) {
		t.Fatalf("deployers = %q, want %q", c.deployers, want)
	}
}

func TestRunCSRSubcommand(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "agent.key")
	csrPath := filepath.Join(dir, "agent.csr")

	err := run(context.Background(), []string{"csr", "-key", keyPath, "-out", csrPath,
		"-name", "deploy-agent, node1.example", "-name", "node1"}, io.Discard, nil)
	if err != nil {
		t.Fatalf("run csr: %v", err)
	}
	info, err := os.Stat(keyPath)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("key mode = %o, want 600", perm)
	}
	data, err := os.ReadFile(csrPath)
	if err != nil {
		t.Fatalf("read csr: %v", err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatalf("csr file holds no PEM block")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("parse csr: %v", err)
	}
	if err := csr.CheckSignature(); err != nil {
		t.Fatalf("csr signature: %v", err)
	}
	want := []string{"deploy-agent", "node1.example", "node1"}
	if !slices.Equal(csr.DNSNames, want) {
		t.Fatalf("csr DNS SANs = %q, want %q", csr.DNSNames, want)
	}

	for _, args := range [][]string{
		{"csr", "-out", csrPath, "-name", "a"},
		{"csr", "-key", keyPath, "-name", "a"},
		{"csr", "-key", keyPath, "-out", csrPath},
		{"csr", "-key", keyPath, "-out", csrPath, "-name", "a", "extra"},
	} {
		if err := run(context.Background(), args, io.Discard, nil); !errors.Is(err, errUsage) {
			t.Fatalf("run(%q) error = %v, want errUsage", args, err)
		}
	}
}
