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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-quicbaas/sdk/go/platformtoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/device/entities"
	"github.com/jeremyhahn/go-trusted-platform/pkg/logging"
	"github.com/jeremyhahn/go-trusted-platform/pkg/storage/quicbaas"
	"github.com/jeremyhahn/go-trusted-platform/pkg/store/datastore"
	"github.com/jeremyhahn/go-trusted-platform/pkg/util"
	v1device "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restdevice "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/device"
	webrouter "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/router"
)

// seederContractServer is the real control-plane seeding surface: the real
// template and profile services over in-memory storage, mounted through the
// real seeder router under /api/v1 on a TLS test server. Nothing on the
// server side is faked, so the seeder client and the handlers are tested
// against each other rather than against each side's assumptions.
type seederContractServer struct {
	server    *httptest.Server
	profiles  *device.ProfileService
	templates *device.TemplateService
}

func newSeederContractServer(t *testing.T) *seederContractServer {
	t.Helper()

	root, templates, profiles := newSeederContractRouter(t)

	server := httptest.NewTLSServer(root)
	t.Cleanup(server.Close)

	return &seederContractServer{server: server, profiles: profiles, templates: templates}
}

// adminTemplates serves templates to the seeder's administrator, whose
// certificate names the system tenant.
func adminTemplates(templates device.DeviceTemplateService) device.DeviceTemplateService {
	return v1device.NewTenantTemplateService(templates, "system",
		func(context.Context) (string, error) { return "system", nil })
}

// adminProfiles is adminTemplates for the profiles.
func adminProfiles(profiles device.DeviceProfileService) device.DeviceProfileService {
	return v1device.NewTenantProfileService(profiles, "system",
		func(context.Context) (string, error) { return "system", nil })
}

// newSeederContractRouter builds the real device REST router over an
// in-memory datastore, the routes the seeder calls on the control plane.
func newSeederContractRouter(t *testing.T) (*mux.Router, *device.TemplateService, *device.ProfileService) {
	t.Helper()

	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	logger := logging.NewLogger(slog.LevelDebug, nil)
	ds := device.NewDatastore(storage, logger)

	templates, err := device.NewTemplateService(ds)
	require.NoError(t, err)
	profiles, err := device.NewProfileService(ds)
	require.NoError(t, err)

	root := mux.NewRouter()
	writer := response.NewResponseWriter(logger, nil)
	restdevice.NewDeviceRouter(logger, writer, adminTemplates(templates), adminProfiles(profiles)).
		RegisterRoutes(root.PathPrefix("/api/v1").Subrouter())
	// The admin-gated route the seeder creates profiles through. The scope
	// gate in front of it (router.DeviceRouter.requireScope) is not under
	// test here; the handler and the profile it stores are.
	admin := v1device.NewTemplateHandler(logger, writer, adminTemplates(templates), profiles, nil)
	root.HandleFunc("/api/v1/device/templates/{id:[0-9]+}/create-profile",
		admin.CreateProfileFromTemplate).Methods(http.MethodPost)

	return root, templates, profiles
}

// seeder returns a Seeder whose HTTP client trusts the test server's
// certificate by its TLS name, exactly as the orchestrator builds it from
// the captured CA bundle.
func (c *seederContractServer) seeder(cfg *BootstrapConfig, discovered []DiscoveredNode) *Seeder {
	pool := x509.NewCertPool()
	pool.AddCert(c.server.Certificate())
	return NewSeeder(SeederParams{
		ControlPlaneAddr: c.server.Listener.Addr().String(),
		Config:           cfg,
		Discovered:       discovered,
		Logger:           orchTestLogger(),
		CPCAPool:         pool,
		ServerName:       "example.com",
	})
}

func writeSeederTemplate(t *testing.T, name string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, []byte("domain: template.local\n"), 0o644))
	return path
}

// TestSeederContract_CreateProfile drives the real seeder against the real
// create-profile handler and asserts the seeder recovers the deterministic
// profile id from the 201 envelope and that the control plane stored the
// profile the seeder described.
func TestSeederContract_CreateProfile(t *testing.T) {
	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	discovered := []DiscoveredNode{
		{
			NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
		},
	}

	s := cp.seeder(cfg, discovered)
	require.NoError(t, s.Seed(context.Background()))

	wantID := util.NewID([]byte("node-02"))
	assert.Equal(t, map[string]uint64{"node-02": wantID}, s.ProfileIDs())

	stored, err := cp.profiles.Get(context.Background(), wantID)
	require.NoError(t, err)
	assert.Equal(t, "node-02", stored.Name)
	assert.Equal(t, entities.DeviceRole(RoleControlPlane), stored.Role)
	require.NotNil(t, stored.MatchRules)
	assert.Equal(t, "00:25:90:00:02:aa", stored.MatchRules.MACPrefix)
	assert.Empty(t, stored.EKCert)

	// The stored config is the seeder's merged config, not the bare
	// template: node identity and the platform domain are applied.
	storedConfig, ok := stored.Config.(map[string]interface{})
	require.True(t, ok, "stored config should be a map, got %T", stored.Config)
	osSection, ok := storedConfig["os"].(map[string]interface{})
	require.True(t, ok, "merged config should carry the os section")
	assert.Equal(t, "node-02", osSection["hostname"])
	assert.Equal(t, cfg.Platform.Domain, storedConfig["domain"], "platform global identity must overwrite the template placeholder")
	require.NotNil(t, stored.PlatformdConfig)
	assert.Equal(t, storedConfig, stored.PlatformdConfig.Inline)
}

// TestSeederContract_CreateProfile_Idempotent verifies that seeding the same
// host twice yields the same profile id both times and leaves one profile.
func TestSeederContract_CreateProfile_Idempotent(t *testing.T) {
	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	discovered := []DiscoveredNode{
		{
			NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
		},
	}

	first := cp.seeder(cfg, discovered)
	require.NoError(t, first.Seed(context.Background()))
	second := cp.seeder(cfg, discovered)
	require.NoError(t, second.Seed(context.Background()))

	assert.Equal(t, first.ProfileIDs(), second.ProfileIDs())
	count, err := cp.profiles.Count(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

// TestSeederContract_LeavesAnotherTenantsRecords seeds a control plane where
// another tenant holds a template under the ID of a seeded role, and then one
// where it holds a profile under the ID of a seeded host. The first seeding
// succeeds in the system tenant, the second is refused with 409, and the other
// tenant's records stay as they were stored.
func TestSeederContract_LeavesAnotherTenantsRecords(t *testing.T) {
	const foreignTenant = "tenant-b"
	ctx := context.Background()

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	discovered := []DiscoveredNode{
		{
			NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
		},
	}
	templateID := util.NewID([]byte(RoleControlPlane))
	profileID := util.NewID([]byte("node-02"))

	t.Run("template", func(t *testing.T) {
		cp := newSeederContractServer(t)
		require.NoError(t, cp.templates.Save(ctx, &entities.DeviceTemplate{
			ID: templateID, TenantID: foreignTenant, Name: "theirs", Role: entities.DeviceRoleEdge,
			Config: []byte("hostname: theirs\n"),
		}))
		before, err := cp.templates.Get(ctx, templateID)
		require.NoError(t, err)

		s := cp.seeder(cfg, discovered)
		require.NoError(t, s.Seed(ctx))

		after, err := cp.templates.Get(ctx, templateID)
		require.NoError(t, err)
		assert.Equal(t, before, after)
		seeded, err := adminTemplates(cp.templates).Get(ctx, templateID)
		require.NoError(t, err)
		assert.Equal(t, RoleControlPlane, seeded.Name)
		assert.Equal(t, "system", seeded.TenantID)

		profile, err := cp.profiles.Get(ctx, profileID)
		require.NoError(t, err)
		assert.Equal(t, "system", profile.TenantID)
		assert.Equal(t, entities.DeviceRole(RoleControlPlane), profile.Role)
	})

	t.Run("profile", func(t *testing.T) {
		cp := newSeederContractServer(t)
		require.NoError(t, cp.profiles.Save(ctx, &entities.DeviceProfile{
			ID: profileID, TenantID: foreignTenant, Name: "theirs", Role: entities.DeviceRoleEdge,
		}))
		before, err := cp.profiles.Get(ctx, profileID)
		require.NoError(t, err)

		s := cp.seeder(cfg, discovered)
		var failed ErrProfileCreateFailed
		require.ErrorAs(t, s.Seed(ctx), &failed)
		assert.Equal(t, "node-02", failed.Hostname)
		assert.Equal(t, http.StatusConflict, failed.StatusCode)

		after, err := cp.profiles.Get(ctx, profileID)
		require.NoError(t, err)
		assert.Equal(t, before, after)
	})
}

// TestSeeder_WritesOnlyTemplatesAndProfiles records every request the real
// seeder sends to the real device REST handlers and verifies that its only
// writes are one template upload per role and one profile creation per node:
// each upload names its role, and each creation its node's hostname and role
// on the template of that role. Tenants, administrators, principals and
// cluster-wide settings reach a control plane through the signed seed, never
// through this phase.
func TestSeeder_WritesOnlyTemplatesAndProfiles(t *testing.T) {
	templateUpload := func(role string) string {
		return "template upload: role " + role
	}
	profileCreation := func(templateID, hostname, role string) string {
		return "profile creation: template " + templateID + ", hostname " + hostname + ", role " + role
	}
	createProfilePath := regexp.MustCompile(`^/api/v1/device/templates/([0-9]+)/create-profile$`)

	root, templates, profiles := newSeederContractRouter(t)

	var mu sync.Mutex
	var writes []string
	// The recorder is in front of the router, so a write to a route the
	// device router does not serve is recorded as well.
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		// A body that does not decode leaves the write recorded by its
		// method and path, which no expected write equals.
		write := r.Method + " " + r.URL.Path
		createProfile := createProfilePath.FindStringSubmatch(r.URL.Path)
		switch {
		case r.Method == http.MethodGet || r.Method == http.MethodHead:
			write = ""
		case write == "POST /api/v1/platform/devices/templates":
			var upload templateRequest
			if json.Unmarshal(body, &upload) == nil {
				write = templateUpload(upload.Role)
			}
		case r.Method == http.MethodPost && createProfile != nil:
			var creation createProfileRequest
			if json.Unmarshal(body, &creation) == nil {
				write = profileCreation(createProfile[1], creation.Overrides.Name, creation.Overrides.Role)
			}
		}
		if write != "" {
			mu.Lock()
			writes = append(writes, write)
			mu.Unlock()
		}
		root.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	cp := &seederContractServer{server: server, profiles: profiles}

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
		RoleWorker:       writeSeederTemplate(t, "worker.yaml"),
	}
	s := cp.seeder(cfg, []DiscoveredNode{
		{
			NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
		},
		{
			NodeConfig:     NodeConfig{Hostname: "node-03", Role: RoleWorker, MACs: []string{"00:25:90:00:03:aa"}},
			DiscoveredMACs: []string{"00:25:90:00:03:aa"},
		},
	})
	require.NoError(t, s.Seed(context.Background()))

	mu.Lock()
	defer mu.Unlock()
	require.Len(t, writes, 4, "the seeder writes role templates and node profiles only")
	// The seeder ranges over the template map, so the uploads come in any
	// order; both precede the first profile.
	assert.ElementsMatch(t, []string{
		templateUpload(RoleControlPlane),
		templateUpload(RoleWorker),
	}, writes[:2], "one template upload per role")

	// The control plane derives a role template's ID from the role.
	templateIDs := make(map[string]string, len(cfg.Templates))
	for _, role := range []string{RoleControlPlane, RoleWorker} {
		id := util.NewID([]byte(role))
		stored, err := templates.Get(context.Background(), id)
		require.NoError(t, err, "template of role %s", role)
		assert.Equal(t, entities.DeviceRole(role), stored.Role)
		templateIDs[role] = strconv.FormatUint(id, 10)
	}
	assert.Equal(t, []string{
		profileCreation(templateIDs[RoleControlPlane], "node-02", RoleControlPlane),
		profileCreation(templateIDs[RoleWorker], "node-03", RoleWorker),
	}, writes[2:], "one profile per node, from the template of its role")

	count, err := cp.profiles.Count(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, count)
}

// TestSeederContract_CreateProfile_EKCertRefused verifies that a node
// carrying a prestaged EK certificate fails seeding loudly: the
// unauthenticated route refuses the certificate with 400 and no profile is
// created, rather than binding hardware identity without a credential.
func TestSeederContract_CreateProfile_EKCertRefused(t *testing.T) {
	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	s := cp.seeder(cfg, nil)
	ids, err := s.uploadTemplates(context.Background())
	require.NoError(t, err)
	templateID := ids[RoleControlPlane]
	require.NotEmpty(t, templateID)

	// The seeder no longer posts here (it uses the admin route), so the
	// request is built by hand: the ungated route must still refuse an EK
	// and the first-use flag must not slip through with it.
	ekCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.server.Certificate().Raw}))
	encoded, err := json.Marshal(map[string]any{
		"hostname":     "node-02",
		"role":         RoleControlPlane,
		"ek_cert":      ekCert,
		"ek_first_use": true,
	})
	require.NoError(t, err)
	url := "https://" + cp.server.Listener.Addr().String() +
		"/api/v1/platform/devices/templates/" + templateID + "/create-profile"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(string(encoded)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cp.server.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	count, countErr := cp.profiles.Count(context.Background())
	require.NoError(t, countErr)
	assert.Equal(t, 0, count)
}

// TestSeederContract_CreateProfile_FirstUseOnlyNotHonoured posts ek_first_use
// alone, with no ek_cert, to the ungated create-profile route. The case above
// is refused for its ek_cert, so it cannot show the flag is ignored: here
// nothing else is wrong with the request, and the route must still not open
// a first-use window. It refuses the request or stores the profile with the
// flag cleared.
func TestSeederContract_CreateProfile_FirstUseOnlyNotHonoured(t *testing.T) {
	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	s := cp.seeder(cfg, nil)
	ids, err := s.uploadTemplates(context.Background())
	require.NoError(t, err)
	templateID := ids[RoleControlPlane]
	require.NotEmpty(t, templateID)

	encoded, err := json.Marshal(map[string]any{
		"hostname":     "node-03",
		"role":         RoleControlPlane,
		"ek_first_use": true,
	})
	require.NoError(t, err)
	url := "https://" + cp.server.Listener.Addr().String() +
		"/api/v1/platform/devices/templates/" + templateID + "/create-profile"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(string(encoded)))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cp.server.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusBadRequest {
		count, countErr := cp.profiles.Count(context.Background())
		require.NoError(t, countErr)
		assert.Equal(t, 0, count)
		return
	}
	require.Less(t, resp.StatusCode, 300, "the ungated route either refuses or stores the profile")
	stored, err := cp.profiles.Get(context.Background(), util.NewID([]byte("node-03")))
	require.NoError(t, err)
	assert.False(t, stored.EKFirstUse, "the ungated route must not set ek_first_use")
}

// TestSeeder_SetsEKFirstUse verifies that a node discovery found no EK for
// is seeded through the admin route with EKFirstUse set and no EK, so config
// delivery pins the first EK it presents (#2608 slice 4).
func TestSeeder_SetsEKFirstUse(t *testing.T) {
	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	s := cp.seeder(cfg, []DiscoveredNode{
		{
			NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
		},
	})
	require.NoError(t, s.Seed(context.Background()))

	wantID := util.NewID([]byte("node-02"))
	assert.Equal(t, map[string]uint64{"node-02": wantID}, s.ProfileIDs())
	stored, err := cp.profiles.Get(context.Background(), wantID)
	require.NoError(t, err)
	assert.True(t, stored.EKFirstUse, "a node without an EK is left to first use")
	assert.Empty(t, stored.EKCert)
}

// TestSeeder_NodeWithEK_NoFirstUse verifies that a node whose EK discovery
// read is seeded with that EK prestaged and without EKFirstUse (#2608
// slice 5).
func TestSeeder_NodeWithEK_NoFirstUse(t *testing.T) {
	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	// Any PEM certificate stands in for the EK certificate; the test
	// server's own certificate avoids generating a second key pair.
	ekCert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cp.server.Certificate().Raw}))
	s := cp.seeder(cfg, []DiscoveredNode{
		{
			NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
			DiscoveredEK:   &DiscoveredEK{CertPEM: ekCert, Source: EKSourceConfig},
		},
	})
	require.NoError(t, s.Seed(context.Background()))

	wantID := util.NewID([]byte("node-02"))
	stored, err := cp.profiles.Get(context.Background(), wantID)
	require.NoError(t, err)
	assert.Equal(t, ekCert, stored.EKCert)
	assert.False(t, stored.EKFirstUse, "a node with an EK is not left to first use")
}

// TestSeederContract_CreateProfile_NullConfig verifies that an explicit
// JSON null config is refused with 400 by the real mounted router and
// services and that nothing is stored — the handler-level unit test alone
// cannot prove the route wiring.
func TestSeederContract_CreateProfile_NullConfig(t *testing.T) {
	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{
		RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
	}
	s := cp.seeder(cfg, nil)
	ids, err := s.uploadTemplates(context.Background())
	require.NoError(t, err)
	templateID := ids[RoleControlPlane]
	require.NotEmpty(t, templateID)

	url := "https://" + cp.server.Listener.Addr().String() +
		"/api/v1/platform/devices/templates/" + templateID + "/create-profile"
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url,
		strings.NewReader(`{"hostname":"node-02","config":null}`))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cp.server.Client().Do(req)
	require.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, resp.StatusCode)
	assert.Contains(t, string(body), "config is null")
	count, countErr := cp.profiles.Count(context.Background())
	require.NoError(t, countErr)
	assert.Equal(t, 0, count)
}

// TestSeederContract_CreateProfile_UnknownTemplate verifies the seeder
// surfaces the handler's error when the template id does not exist on the
// control plane, rather than recording a profile id.
func TestSeederContract_CreateProfile_UnknownTemplate(t *testing.T) {
	cp := newSeederContractServer(t)

	s := cp.seeder(minimalConfig(), []DiscoveredNode{
		{
			NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane},
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
		},
	})

	err := s.createProfiles(context.Background(), map[string]string{RoleControlPlane: "12345"})

	var createErr ErrProfileCreateFailed
	require.ErrorAs(t, err, &createErr)
	assert.Equal(t, "node-02", createErr.Hostname)
	assert.Empty(t, s.ProfileIDs())
}

// seederWithConfigDir returns a Seeder wired exactly as the orchestrator
// wires it, including the bootstrap YAML's own directory, so relative
// template paths resolve the same way on both sides.
func (c *seederContractServer) seederWithConfigDir(cfg *BootstrapConfig, discovered []DiscoveredNode, configDir string) *Seeder {
	pool := x509.NewCertPool()
	pool.AddCert(c.server.Certificate())
	return NewSeeder(SeederParams{
		ControlPlaneAddr: c.server.Listener.Addr().String(),
		Config:           cfg,
		Discovered:       discovered,
		Logger:           orchTestLogger(),
		CPCAPool:         pool,
		ServerName:       "example.com",
		ConfigDir:        configDir,
	})
}

// relativeTemplateFixture plants the same relatively-named template in two
// places with distinguishable content — one beside the bootstrap YAML, one
// under the process working directory — and moves the process into the
// latter. Every resolution of the relative path therefore has two candidate
// files to choose between, and which one a code path picked is visible in
// the content it produced. Returns the config directory and the relative
// path to put in Templates.
func relativeTemplateFixture(t *testing.T) (configDir, relPath string) {
	t.Helper()

	relPath = filepath.Join("roles", "control-plane.yaml")

	configDir = t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(configDir, "roles"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(configDir, relPath),
		[]byte("source: config-dir\n"), 0o644))

	cwd := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(cwd, "roles"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(cwd, relPath),
		[]byte("source: cwd\n"), 0o644))

	// t.Chdir restores the previous directory at the end of the test.
	t.Chdir(cwd)

	return configDir, relPath
}

// TestSeederContract_RelativeTemplateResolvesAgainstConfigDir is the
// non-vacuous verification for #172: with a same-named template present both
// beside the bootstrap YAML and under the process working directory, every
// path that reads the role's template must select the one beside the YAML.
//
// It asserts all three readers at once, because the defect was that they
// disagreed: the orchestrator's own resolution (which stages the per-node
// config to virtual media and derives the control-plane TLS name), the
// seeder's template upload (which decides the template body the control
// plane stores for the whole role), and the seeder's per-node merge (which
// decides the config that reaches the hardware).
func TestSeederContract_RelativeTemplateResolvesAgainstConfigDir(t *testing.T) {
	configDir, relPath := relativeTemplateFixture(t)

	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{RoleControlPlane: relPath}
	cfg.Nodes = []NodeConfig{
		{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
	}
	discovered := []DiscoveredNode{
		{
			NodeConfig:     cfg.Nodes[0],
			DiscoveredMACs: []string{"00:25:90:00:02:aa"},
		},
	}

	// The orchestrator's own read — the dry-run plan and the real
	// virtual-media staging share this seam.
	o := &Orchestrator{config: cfg, configDir: configDir, logger: orchTestLogger()}
	resolved, err := o.resolveNodeConfig("node-02", RoleControlPlane, nil)
	require.NoError(t, err)
	assert.Contains(t, resolved, "source: config-dir",
		"orchestrator resolveNodeConfig must read the template beside the bootstrap config")

	// The seeder's two reads, driven through a real Seed against the real
	// control-plane handlers.
	s := cp.seederWithConfigDir(cfg, discovered, configDir)
	require.NoError(t, s.Seed(context.Background()))

	page, err := cp.templates.Page(context.Background(), datastore.PageQuery{Page: 1, PageSize: 10})
	require.NoError(t, err)
	require.Len(t, page.Entities, 1, "seeder should have uploaded exactly one template")
	var uploaded map[string]interface{}
	require.NoError(t, json.Unmarshal(page.Entities[0].Config, &uploaded))
	assert.Equal(t, "config-dir", uploaded["source"],
		"uploadTemplates must POST the template beside the bootstrap config")

	stored, err := cp.profiles.Get(context.Background(), util.NewID([]byte("node-02")))
	require.NoError(t, err)
	storedConfig, ok := stored.Config.(map[string]interface{})
	require.True(t, ok, "stored config should be a map, got %T", stored.Config)
	assert.Equal(t, "config-dir", storedConfig["source"],
		"buildMergedConfig must merge the template beside the bootstrap config")
}

// TestSeederContract_RelativeTemplateMissingBesideConfigIsNotFound is the
// error half: a template that exists only under the process working
// directory must not satisfy a relative entry, and the reported path must be
// the resolved one so the operator can see where the seeder actually looked.
func TestSeederContract_RelativeTemplateMissingBesideConfigIsNotFound(t *testing.T) {
	configDir, relPath := relativeTemplateFixture(t)

	// Remove the copy beside the config; only the CWD copy remains.
	require.NoError(t, os.Remove(filepath.Join(configDir, relPath)))

	cp := newSeederContractServer(t)

	cfg := minimalConfig()
	cfg.Templates = map[string]string{RoleControlPlane: relPath}
	cfg.Nodes = []NodeConfig{
		{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
	}
	discovered := []DiscoveredNode{
		{NodeConfig: cfg.Nodes[0], DiscoveredMACs: []string{"00:25:90:00:02:aa"}},
	}

	s := cp.seederWithConfigDir(cfg, discovered, configDir)
	err := s.Seed(context.Background())
	require.Error(t, err, "a template present only in the CWD must not satisfy a relative entry")

	var notFound ErrTemplateFileNotFound
	require.ErrorAs(t, err, &notFound)
	assert.Equal(t, filepath.Join(configDir, relPath), notFound.Path,
		"the reported path must be the resolved path, not the path as written")

	count, err := cp.templates.Count(context.Background())
	require.NoError(t, err)
	assert.Zero(t, count, "no template should be stored when resolution fails")
}

// newSeederClientCertificate issues an in-test ECDSA P-256 CA and, under it,
// a client certificate for admin@system with ExtKeyUsageClientAuth: the
// shape of the firstboot admin bundle the control plane's mTLS gate accepts.
// It returns the client certificate and the pool that verifies it.
func newSeederClientCertificate(t *testing.T) (*tls.Certificate, *x509.CertPool) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "seeder contract test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "admin@system"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, clientTemplate, caCert, &clientKey.PublicKey, caKey)
	require.NoError(t, err)

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return &tls.Certificate{Certificate: [][]byte{clientDER}, PrivateKey: clientKey}, pool
}

// TestSeederContract_PresentsClientCertificate pins #178: the seeder
// authenticates to the control plane with the firstboot admin bundle. Behind
// a TLS server that requires and verifies a client certificate, Seed with
// SeederParams.ClientCertificate uploads the role template; Seed without it
// fails and stores nothing.
func TestSeederContract_PresentsClientCertificate(t *testing.T) {
	clientCert, clientCAs := newSeederClientCertificate(t)

	newServer := func(t *testing.T) (*httptest.Server, *device.TemplateService) {
		root, templates, _ := newSeederContractRouter(t)
		server := httptest.NewUnstartedServer(root)
		server.TLS = &tls.Config{
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  clientCAs,
		}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server, templates
	}

	seed := func(t *testing.T, server *httptest.Server, cert *tls.Certificate) error {
		cfg := minimalConfig()
		cfg.Templates = map[string]string{
			RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
		}
		discovered := []DiscoveredNode{
			{
				NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
				DiscoveredMACs: []string{"00:25:90:00:02:aa"},
			},
		}
		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())
		s := NewSeeder(SeederParams{
			ControlPlaneAddr:  server.Listener.Addr().String(),
			Config:            cfg,
			Discovered:        discovered,
			Logger:            orchTestLogger(),
			CPCAPool:          pool,
			ServerName:        "example.com",
			ClientCertificate: cert,
		})
		return s.Seed(context.Background())
	}

	t.Run("with the admin bundle the template is uploaded", func(t *testing.T) {
		server, templates := newServer(t)
		require.NoError(t, seed(t, server, clientCert))

		count, err := templates.Count(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 1, count)
	})

	t.Run("without a client certificate seeding fails", func(t *testing.T) {
		server, templates := newServer(t)
		require.Error(t, seed(t, server, nil))

		count, err := templates.Count(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 0, count)
	})
}

// seederScopePeers admits a verified client certificate with fixed scopes,
// as the daemon's REST mTLS authenticator does: it gives an administrator's
// certificate the operator scope "*:*" (pkg/api/daemon mtlsOperatorScope).
type seederScopePeers struct {
	scopes []string
}

func (p seederScopePeers) AuthenticatePeer(_ context.Context, chain []*x509.Certificate) (*platformtoken.AuthorizedContext, error) {
	return &platformtoken.AuthorizedContext{
		Subject:  chain[0].Subject.CommonName,
		Username: chain[0].Subject.CommonName,
		Scopes:   p.scopes,
	}, nil
}

// seederScopeAuthorizer puts DeviceRouter's routes behind the REST scope
// guard, as the daemon's restScopeAuthorizer does for a request that carries
// no caller yet.
type seederScopeAuthorizer struct {
	guard *restapi.ScopeGuard
}

func (a seederScopeAuthorizer) RequireScope(scope string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return a.guard.Require(scope, next.ServeHTTP)
	}
}

// TestSeederContract_CreateProfileThroughScopeGate seeds through the
// create-profile route as production mounts it: DeviceRouter's requireScope
// (device:write) in front of the handler, the caller authenticated by the
// firstboot admin certificate. With the scopes the daemon gives that
// certificate the seed succeeds and stores the profile; with read-only scopes
// the gate refuses it.
func TestSeederContract_CreateProfileThroughScopeGate(t *testing.T) {
	clientCert, clientCAs := newSeederClientCertificate(t)

	newServer := func(t *testing.T, scopes []string) (*httptest.Server, *device.ProfileService) {
		root, _, profiles := newSeederContractScopedRouter(t, scopes)
		server := httptest.NewUnstartedServer(root)
		server.TLS = &tls.Config{
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  clientCAs,
		}
		server.StartTLS()
		t.Cleanup(server.Close)
		return server, profiles
	}

	seed := func(t *testing.T, server *httptest.Server) error {
		cfg := minimalConfig()
		cfg.Templates = map[string]string{
			RoleControlPlane: writeSeederTemplate(t, "control-plane.yaml"),
		}
		pool := x509.NewCertPool()
		pool.AddCert(server.Certificate())
		s := NewSeeder(SeederParams{
			ControlPlaneAddr: server.Listener.Addr().String(),
			Config:           cfg,
			Discovered: []DiscoveredNode{
				{
					NodeConfig:     NodeConfig{Hostname: "node-02", Role: RoleControlPlane, MACs: []string{"00:25:90:00:02:aa"}},
					DiscoveredMACs: []string{"00:25:90:00:02:aa"},
				},
			},
			Logger:            orchTestLogger(),
			CPCAPool:          pool,
			ServerName:        "example.com",
			ClientCertificate: clientCert,
		})
		return s.Seed(context.Background())
	}

	t.Run("the admin certificate's scopes pass device:write", func(t *testing.T) {
		server, profiles := newServer(t, []string{"*:*"})
		require.NoError(t, seed(t, server))

		stored, err := profiles.Get(context.Background(), util.NewID([]byte("node-02")))
		require.NoError(t, err)
		assert.True(t, stored.EKFirstUse)
	})

	t.Run("without device:write the gate refuses the seed", func(t *testing.T) {
		server, profiles := newServer(t, []string{"device:read"})
		require.Error(t, seed(t, server))

		count, err := profiles.Count(context.Background())
		require.NoError(t, err)
		assert.Equal(t, 0, count)
	})
}

// newSeederContractScopedRouter is newSeederContractRouter with the
// admin-gated create-profile route mounted through router.DeviceRouter and its
// device:write scope gate, the gate admitting callers with the given scopes.
func newSeederContractScopedRouter(t *testing.T, scopes []string) (*mux.Router, *device.TemplateService, *device.ProfileService) {
	t.Helper()

	storage := quicbaas.NewMockStorage()
	require.NoError(t, storage.Start(context.Background()))
	logger := logging.NewLogger(slog.LevelDebug, nil)
	ds := device.NewDatastore(storage, logger)

	templates, err := device.NewTemplateService(ds)
	require.NoError(t, err)
	profiles, err := device.NewProfileService(ds)
	require.NoError(t, err)

	root := mux.NewRouter()
	api := root.PathPrefix("/api/v1").Subrouter()
	writer := response.NewResponseWriter(logger, nil)
	restdevice.NewDeviceRouter(logger, writer, templates, profiles).RegisterRoutes(api)

	deviceRouter, err := webrouter.NewDeviceRouter(nil, nil,
		v1device.NewCRUDHandler(logger, writer, nil, profiles),
		v1device.NewTemplateHandler(logger, writer, adminTemplates(templates), profiles, nil),
		nil, nil)
	require.NoError(t, err)
	guard := restapi.NewScopeGuard(nil, seederScopePeers{scopes: scopes}, logger.Slog())
	deviceRouter.SetScopeAuthorizer(seederScopeAuthorizer{guard: guard})
	deviceRouter.RegisterRoutes(api)

	return root, templates, profiles
}
