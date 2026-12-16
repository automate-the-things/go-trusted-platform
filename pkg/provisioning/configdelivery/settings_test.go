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

package configdelivery

import (
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
)

// newSettingsService builds a config delivery service for profile with the
// given `provisioning:` settings applied, as the daemon and the webservice
// registry do.
func newSettingsService(t *testing.T, profile *entities.DeviceProfile, settings *Settings) *Service {
	t.Helper()
	params := ServiceParams{
		ProfileService: &mockProfileResolver{
			findConfigFunc: func(ctx context.Context, ekSerial, mac string) (*entities.DeviceProfile, error) {
				return profile, nil
			},
		},
		EABService: boundEAB(profile),
		BaseURL:    "https://platform.example.com",
		Logger:     logging.NewLogger(slog.LevelDebug, nil),
	}
	settings.Apply(&params)
	svc, err := NewService(params)
	if err != nil {
		t.Fatalf("unexpected error creating service: %v", err)
	}
	return svc
}

// TestConfigDelivery_RequireEK_DefaultTrue holds "a pre-registered device's
// EK is required by default" (#2608): with no `provisioning:` section, or one
// without `require-ek`, a profile with no prestaged EK is refused.
func TestConfigDelivery_RequireEK_DefaultTrue(t *testing.T) {
	for name, settings := range map[string]*Settings{
		"no provisioning section": nil,
		"require-ek unset":        {},
		"require-ek true":         {RequireEK: boolPtr(true)},
	} {
		t.Run(name, func(t *testing.T) {
			params := ServiceParams{}
			settings.Apply(&params)
			if params.RequireEKMatch != nil && !*params.RequireEKMatch {
				t.Fatalf("RequireEKMatch = false, want unset or true")
			}

			profile := &entities.DeviceProfile{ID: 1, Config: map[string]string{"platform": "config"}}
			svc := newSettingsService(t, profile, settings)
			configResp, _, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, ""))
			var required ErrEKCertRequired
			if !errors.As(err, &required) {
				t.Fatalf("expected ErrEKCertRequired, got %T: %v", err, err)
			}
			if configResp != nil {
				t.Fatal("expected no config for a profile without an EK")
			}
		})
	}
}

// TestConfigDelivery_RequireEK_SettingRelaxes holds "an admin setting
// relaxes that" (#2608): `require-ek: false` delivers a profile with no
// prestaged EK, while a profile that has one still refuses a different EK.
func TestConfigDelivery_RequireEK_SettingRelaxes(t *testing.T) {
	relaxed := &Settings{RequireEK: boolPtr(false)}

	profile := &entities.DeviceProfile{ID: 1, Config: map[string]string{"platform": "config"}}
	svc := newSettingsService(t, profile, relaxed)
	configResp, pendingResp, err := svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, ""))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if pendingResp != nil || configResp == nil || configResp.Status != "ok" {
		t.Fatalf("expected the config, got %+v / %+v", configResp, pendingResp)
	}

	prestagedPEM, _ := newSelfSignedEKCert(t)
	_, presentedB64 := newSelfSignedEKCert(t)
	pinned := &entities.DeviceProfile{ID: 1, EKCert: prestagedPEM, Config: map[string]string{"platform": "config"}}
	svc = newSettingsService(t, pinned, relaxed)
	_, _, err = svc.ResolveConfig(context.Background(), ekConfigRequest(t, svc, presentedB64))
	var mismatch ErrEKCertMismatch
	if !errors.As(err, &mismatch) {
		t.Fatalf("expected ErrEKCertMismatch, got %T: %v", err, err)
	}

	// Apply copies the value, so a later change to the settings cannot flip
	// a running service.
	params := ServiceParams{}
	relaxed.Apply(&params)
	*relaxed.RequireEK = true
	if params.RequireEKMatch == nil || *params.RequireEKMatch {
		t.Fatalf("RequireEKMatch = %v, want false", params.RequireEKMatch)
	}
}
