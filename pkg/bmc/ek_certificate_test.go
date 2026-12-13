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

package bmc

import (
	"context"
	"errors"
	"testing"
)

// No vendor this package supports exposes the host TPM's EK certificate:
// Redfish has no standard property for it and IPMI has no command. Both
// clients say so with ErrEKNotExposed, before any request, so discovery
// falls back to the operator's bootstrap.yaml or to first use.
func TestRedfish_EKCertificate(t *testing.T) {
	c := &redfishClient{}
	got, err := c.EKCertificate(context.Background())
	var notExposed ErrEKNotExposed
	if !errors.As(err, &notExposed) {
		t.Fatalf("EKCertificate error = %v, want ErrEKNotExposed", err)
	}
	if notExposed.Protocol != "redfish" {
		t.Errorf("Protocol = %q, want redfish", notExposed.Protocol)
	}
	if got != nil {
		t.Errorf("EKCertificate = %q, want nil", got)
	}
}

func TestIPMI_EKCertificate_NotExposed(t *testing.T) {
	c := &ipmiClient{}
	got, err := c.EKCertificate(context.Background())
	var notExposed ErrEKNotExposed
	if !errors.As(err, &notExposed) {
		t.Fatalf("EKCertificate error = %v, want ErrEKNotExposed", err)
	}
	if notExposed.Protocol != "ipmi" {
		t.Errorf("Protocol = %q, want ipmi", notExposed.Protocol)
	}
	if got != nil {
		t.Errorf("EKCertificate = %q, want nil", got)
	}
}

func TestMockClient_EKCertificate(t *testing.T) {
	m := NewMockClient()
	if _, err := m.EKCertificate(context.Background()); !errors.As(err, new(ErrEKNotExposed)) {
		t.Fatalf("empty mock EKCertificate error = %v, want ErrEKNotExposed", err)
	}
	m.EKCertPEM = []byte("pem")
	got, err := m.EKCertificate(context.Background())
	if err != nil || string(got) != "pem" {
		t.Fatalf("EKCertificate = %q, %v; want pem, nil", got, err)
	}
	if m.EKCertificateCalls() != 2 {
		t.Errorf("EKCertificateCalls = %d, want 2", m.EKCertificateCalls())
	}
}
