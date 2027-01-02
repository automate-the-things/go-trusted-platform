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

package bootstrap

import (
	"context"
	"crypto/tls"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/memguard"
)

const (
	adminCertFile = "admin.crt"
	adminKeyFile  = "admin.key"

	// adminBundlePollInterval spaces the looks at admin_bundle_dir.
	adminBundlePollInterval = 5 * time.Second
)

// LoadAdminCertificate reads the system administrator's client certificate
// and key from dir. The key file is read into protected memory; the parsed key
// lives on the heap for as long as the returned certificate does.
func LoadAdminCertificate(dir string) (*tls.Certificate, error) {
	certPath, keyPath := filepath.Join(dir, adminCertFile), filepath.Join(dir, adminKeyFile)
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, ErrAdminBundleUnreadable{Path: certPath, Cause: err}
	}
	// The protected reader reports a missing file as text only; the caller
	// waits for one, so it is told apart here.
	if _, err := os.Stat(keyPath); err != nil {
		return nil, ErrAdminBundleUnreadable{Path: keyPath, Cause: err}
	}
	key, err := memguard.NewMemoryEnclaveFromFile(keyPath)
	if err != nil {
		return nil, ErrAdminBundleUnreadable{Path: keyPath, Cause: err}
	}
	defer key.Destroy()

	var certificate tls.Certificate
	if err := key.Open(func(keyPEM []byte) error {
		certificate, err = tls.X509KeyPair(certPEM, keyPEM)
		return err
	}); err != nil {
		return nil, ErrAdminBundleUnreadable{Path: keyPath, Cause: err}
	}
	return &certificate, nil
}

// adminCertificate returns the client certificate the seeder presents. A
// control plane creates the bundle on its first boot, so files that are not
// there yet are waited for, as long as a node is waited for after its install.
// A file that is there and cannot be used ends the wait. Without
// admin_bundle_dir there is no certificate to present.
func (o *Orchestrator) adminCertificate(ctx context.Context) (*tls.Certificate, error) {
	dir := o.config.AdminBundleDir
	if dir == "" {
		o.logger.Warn("bootstrap: admin_bundle_dir is not set, seeding without a client certificate; the control plane refuses this on its gated device routes")
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, o.config.EffectivePostInstallHealthTimeout())
	defer cancel()
	tick, stop := o.newTicker(adminBundlePollInterval)
	defer stop()

	announced := false
	for {
		certificate, err := LoadAdminCertificate(dir)
		if err == nil || !errors.Is(err, fs.ErrNotExist) {
			return certificate, err
		}
		if !announced {
			announced = true
			o.logger.Info("bootstrap: waiting for the admin bundle; copy admin.crt and admin.key from the control plane",
				slog.String("dir", dir))
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(err, ctx.Err())
		case <-tick:
		}
	}
}
