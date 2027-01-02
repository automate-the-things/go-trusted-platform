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

package compute

import (
	"errors"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestRunMigrate_Embedded(t *testing.T) {
	for _, live := range []bool{true, false} {
		for _, format := range allFormats {
			t.Run(string(format), func(t *testing.T) {
				srv := &fakeComputeServer{}
				flags, _ := embeddedFlags(srv, format)
				opts := &migrateOptions{destination: "host-b", live: live, bandwidth: 100}
				if err := runMigrate(flags, "vm-5", opts); err != nil {
					t.Fatalf("runMigrate: %v", err)
				}
				req := srv.migrateReq
				if req.GetVmId() != "vm-5" || req.GetDestinationHost() != "host-b" ||
					req.GetLiveMigration() != live || req.GetBandwidthLimitMbps() != 100 {
					t.Errorf("server got %+v", req)
				}
			})
		}
	}
}

func TestRunMigrate_Errors(t *testing.T) {
	var cfgErr ErrInvalidVMConfig
	if err := runMigrate(&cli.CommonFlags{}, "", &migrateOptions{destination: "b"}); !errors.As(err, &cfgErr) || cfgErr.Field != "id" {
		t.Fatalf("expected ErrInvalidVMConfig on id, got %T: %v", err, err)
	}
	if err := runMigrate(&cli.CommonFlags{}, "vm-5", &migrateOptions{}); !errors.As(err, &cfgErr) || cfgErr.Field != "destination" {
		t.Fatalf("expected ErrInvalidVMConfig on destination, got %T: %v", err, err)
	}
	if err := runMigrate(&cli.CommonFlags{}, "vm-5", &migrateOptions{destination: "b"}); !errors.As(err, new(cli.ErrNoContextSet)) {
		t.Fatalf("expected ErrNoContextSet, got %T: %v", err, err)
	}

	flags, _ := embeddedFlags(&fakeComputeServer{fail: true}, cli.OutputFormatJSON)
	assertOperationFailed(t, runMigrate(flags, "vm-5", &migrateOptions{destination: "b"}), "migrate")

	flags, _ = embeddedFlags(&fakeComputeServer{}, cli.OutputFormat("xml"))
	assertInvalidOutputFormat(t, runMigrate(flags, "vm-5", &migrateOptions{destination: "b"}))
}
