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

package vtpm

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/wire/mcpwire"

	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	"github.com/jeremyhahn/go-trusted-platform/test/integration/helpers"
)

const (
	twoTenantsBudget = 5 * time.Minute

	// tenantListLimit asks for a page that holds everything the suite keeps.
	tenantListLimit = 1000
)

// tenantPair is one transport reached by two callers: system is a caller of
// the system tenant and foreign holds the helpers.ForeignTenantID credential.
// The Unix socket and the CLI serve the system tenant only, so their foreign
// caller comes over gRPC.
type tenantPair struct {
	system  VTPMCommands
	foreign VTPMCommands
}

// tenantGRPCAdapter is a GRPCAdapter that dials with the
// helpers.ForeignTenantID credential.
type tenantGRPCAdapter struct {
	*GRPCAdapter
}

func (g tenantGRPCAdapter) Setup(context.Context) error {
	conn, err := grpc.NewClient(g.endpoint,
		grpc.WithTransportCredentials(credentials.NewTLS(helpers.TenantTLSConfig())))
	if err != nil {
		return ErrGRPCConnection{Endpoint: g.endpoint, Err: err}
	}
	g.conn = conn
	g.client = platformv1.NewVTPMServiceClient(conn)
	return nil
}

// tenantHoldings is what one caller created for the test.
type tenantHoldings struct {
	cmd      VTPMCommands
	bundle   string
	template string
}

// TestVTPMTwoTenants_MultiProtocol asserts that a bundle and a template belong
// to the tenant that created them: on every transport each verb answers
// another tenant's ID as it answers an ID nobody holds, neither tenant lists
// the other's, and an exported package is taken by its own tenant only.
func TestVTPMTwoTenants_MultiProtocol(t *testing.T) {
	foreignREST := NewRESTAdapter()
	foreignREST.client = helpers.NewTenantHTTPClient(DefaultTestTimeout)
	foreignQUIC := NewQUICAdapter()
	foreignQUIC.tlsConfig = helpers.TenantQUICTLSConfig()
	foreignMCP := NewMCPAdapter()
	foreignMCP.httpClient = helpers.NewTenantHTTPClient(DefaultMCPTimeoutVTPM)

	pairs := []tenantPair{
		{system: NewGRPCAdapter(), foreign: tenantGRPCAdapter{NewGRPCAdapter()}},
		{system: NewRESTAdapter(), foreign: foreignREST},
		{system: NewQUICAdapter(), foreign: foreignQUIC},
		{system: NewMCPAdapter(), foreign: foreignMCP},
		{system: NewUnixAdapter(), foreign: tenantGRPCAdapter{NewGRPCAdapter()}},
		{system: NewCLIAdapter(), foreign: tenantGRPCAdapter{NewGRPCAdapter()}},
	}
	for _, pair := range pairs {
		t.Run(pair.system.Name(), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), twoTenantsBudget)
			defer cancel()

			system := createHoldings(t, ctx, pair.system)
			foreign := createHoldings(t, ctx, pair.foreign)
			testOtherTenantsNotFound(t, ctx, system, foreign)
			testOtherTenantsNotFound(t, ctx, foreign, system)
			testPagesAcrossForeignBundles(t, ctx, pair.system, pair.foreign)
			testPackageStaysWithItsTenant(t, ctx, system, foreign)
			testPackageStaysWithItsTenant(t, ctx, foreign, system)
		})
	}
}

// createHoldings connects cmd, creates a bundle and a template as its caller,
// and removes both when the test ends.
func createHoldings(t *testing.T, ctx context.Context, cmd VTPMCommands) tenantHoldings {
	t.Helper()
	require.NoError(t, cmd.Setup(ctx), "%s setup", cmd.Name())
	t.Cleanup(func() { assert.NoError(t, cmd.Teardown(context.Background()), "%s teardown", cmd.Name()) })

	held := tenantHoldings{cmd: cmd, bundle: createOwnBundle(t, ctx, cmd), template: GenerateUniqueTemplateID("two-tenants")}

	_, err := cmd.CreateTemplate(ctx, CreateTemplateOptions{ID: held.template, EKAlgorithm: vtpm.EKAlgorithmRSA})
	require.NoError(t, err, "%s create template", cmd.Name())
	t.Cleanup(func() {
		cleanupCtx, cancel := DefaultTestContext()
		defer cancel()
		_, err := cmd.DeleteTemplate(cleanupCtx, DeleteTemplateOptions{ID: held.template})
		assert.NoError(t, err, "%s delete its own template", cmd.Name())
	})
	return held
}

// createOwnBundle creates a bundle as the caller of cmd, removes it when the
// test ends, and returns its ID.
func createOwnBundle(t *testing.T, ctx context.Context, cmd VTPMCommands) string {
	t.Helper()
	created, err := cmd.CreateBundle(ctx, CreateBundleOptions{
		Mode:        vtpm.BundleModePreAssigned,
		Hostname:    GenerateUniqueVTPMID("two-tenants"),
		EKAlgorithm: vtpm.EKAlgorithmRSA,
	})
	require.NoError(t, err, "%s create bundle", cmd.Name())
	require.NotEmpty(t, created.Bundle.ID)
	id := created.Bundle.ID
	t.Cleanup(func() {
		cleanupCtx, cancel := DefaultTestContext()
		defer cancel()
		_, err := cmd.DeleteBundle(cleanupCtx, DeleteBundleOptions{ID: id})
		assert.NoError(t, err, "%s delete its own bundle", cmd.Name())
	})
	return id
}

// testPagesAcrossForeignBundles creates bundles of both tenants until their IDs
// lie between each other in the order of the list, and requires small pages at
// successive offsets to give each tenant each of its own bundles once. No
// adapter cuts a list, so each page is as the server sent it.
func testPagesAcrossForeignBundles(t *testing.T, ctx context.Context, system, foreign VTPMCommands) {
	t.Helper()
	const pageSize, ownAtLeast, changesAtLeast = 2, 3, 3
	owner := map[string]VTPMCommands{}
	for created, changes := 0, 0; created < ownAtLeast || changes < changesAtLeast; created++ {
		owner[createOwnBundle(t, ctx, system)] = system
		owner[createOwnBundle(t, ctx, foreign)] = foreign
		changes = 0
		ids := slices.Sorted(maps.Keys(owner))
		for i := 1; i < len(ids); i++ {
			if owner[ids[i]] != owner[ids[i-1]] {
				changes++
			}
		}
	}

	for _, cmd := range []VTPMCommands{system, foreign} {
		seen := map[string]int{}
		for offset := 0; ; offset += pageSize {
			page, err := cmd.ListBundles(ctx, ListBundlesOptions{Limit: pageSize, Offset: offset})
			require.NoError(t, err, "%s list at offset %d", cmd.Name(), offset)
			require.LessOrEqual(t, len(page.Bundles), pageSize, "%s page at offset %d", cmd.Name(), offset)
			require.Equal(t, len(page.Bundles), page.Total, "%s total at offset %d", cmd.Name(), offset)
			for _, bundle := range page.Bundles {
				seen[bundle.ID]++
			}
			if len(page.Bundles) < pageSize {
				break
			}
		}
		for id, holder := range owner {
			want := 0
			if holder == cmd {
				want = 1
			}
			assert.Equal(t, want, seen[id], "%s lists %s", cmd.Name(), id)
		}
	}
}

// testOtherTenantsNotFound calls every verb as caller on what other holds.
func testOtherTenantsNotFound(t *testing.T, ctx context.Context, caller, other tenantHoldings) {
	t.Helper()
	cmd := caller.cmd
	archive := filepath.Join(t.TempDir(), "other.tar.gz")
	nonce := []byte("0123456789abcdef")
	bundleVerbs := map[string]func(id string) error{
		"GetBundle":      func(id string) error { _, err := cmd.GetBundle(ctx, GetBundleOptions{ID: id}); return err },
		"DeleteBundle":   func(id string) error { _, err := cmd.DeleteBundle(ctx, DeleteBundleOptions{ID: id}); return err },
		"ValidateBundle": func(id string) error { _, err := cmd.ValidateBundle(ctx, ValidateBundleOptions{ID: id}); return err },
		"GetBundlePath":  func(id string) error { _, err := cmd.GetBundlePath(ctx, GetBundlePathOptions{ID: id}); return err },
		"GetTPMSocketPath": func(id string) error {
			_, err := cmd.GetTPMSocketPath(ctx, GetTPMSocketPathOptions{ID: id})
			return err
		},
		"GetNVRAMPath": func(id string) error { _, err := cmd.GetNVRAMPath(ctx, GetNVRAMPathOptions{ID: id}); return err },
		"Start":        func(id string) error { _, err := cmd.Start(ctx, StartOptions{BundleID: id}); return err },
		"Stop":         func(id string) error { _, err := cmd.Stop(ctx, StopOptions{BundleID: id}); return err },
		"IsRunning":    func(id string) error { _, err := cmd.IsRunning(ctx, IsRunningOptions{BundleID: id}); return err },
		"ReadPCR":      func(id string) error { _, err := cmd.ReadPCR(ctx, ReadPCROptions{BundleID: id}); return err },
		"ExportBundle": func(id string) error {
			_, err := cmd.ExportBundle(ctx, ExportBundleOptions{ID: id, OutputPath: archive})
			return err
		},
		"Quote": func(id string) error {
			_, err := cmd.Quote(ctx, QuoteOptions{BundleID: id, Nonce: nonce, PCRs: []int{0}})
			return err
		},
		"Seal": func(id string) error {
			_, err := cmd.Seal(ctx, SealOptions{BundleID: id, Data: nonce})
			return err
		},
		"Unseal": func(id string) error {
			_, err := cmd.Unseal(ctx, UnsealOptions{BundleID: id, SealedData: nonce})
			return err
		},
		"ExtendPCR": func(id string) error {
			_, err := cmd.ExtendPCR(ctx, ExtendPCROptions{BundleID: id, PCRIndex: 16, Data: nonce})
			return err
		},
	}
	for verb, call := range bundleVerbs {
		requireAnsweredAsUnknown(t, cmd.Name()+" "+verb, call, other.bundle)
	}
	templateVerbs := map[string]func(id string) error{
		"GetTemplate":    func(id string) error { _, err := cmd.GetTemplate(ctx, GetTemplateOptions{ID: id}); return err },
		"DeleteTemplate": func(id string) error { _, err := cmd.DeleteTemplate(ctx, DeleteTemplateOptions{ID: id}); return err },
		"CloneTemplate": func(id string) error {
			_, err := cmd.CloneTemplate(ctx, CloneTemplateOptions{TemplateID: id, Hostname: "two-tenants-clone"})
			return err
		},
	}
	for verb, call := range templateVerbs {
		requireAnsweredAsUnknown(t, cmd.Name()+" "+verb, call, other.template)
	}

	bundles, err := cmd.ListBundles(ctx, ListBundlesOptions{Limit: tenantListLimit})
	require.NoError(t, err, "%s list bundles", cmd.Name())
	var bundleIDs []string
	for _, bundle := range bundles.Bundles {
		bundleIDs = append(bundleIDs, bundle.ID)
	}
	require.Contains(t, bundleIDs, caller.bundle, cmd.Name())
	require.NotContains(t, bundleIDs, other.bundle, cmd.Name())

	templates, err := cmd.ListTemplates(ctx, ListTemplatesOptions{Limit: tenantListLimit})
	require.NoError(t, err, "%s list templates", cmd.Name())
	var templateIDs []string
	for _, template := range templates.Templates {
		templateIDs = append(templateIDs, template.ID)
	}
	require.Contains(t, templateIDs, caller.template, cmd.Name())
	require.NotContains(t, templateIDs, other.template, cmd.Name())

	// The refused calls left the other tenant's bundle and template in place.
	_, err = other.cmd.GetBundle(ctx, GetBundleOptions{ID: other.bundle})
	require.NoError(t, err, "%s get its own bundle", other.cmd.Name())
	_, err = other.cmd.GetTemplate(ctx, GetTemplateOptions{ID: other.template})
	require.NoError(t, err, "%s get its own template", other.cmd.Name())
}

// testPackageStaysWithItsTenant exports and deletes owner's bundle, which
// other cannot import and owner can.
func testPackageStaysWithItsTenant(t *testing.T, ctx context.Context, owner, other tenantHoldings) {
	t.Helper()
	exported, err := owner.cmd.ExportBundle(ctx, ExportBundleOptions{
		ID:         owner.bundle,
		OutputPath: filepath.Join(t.TempDir(), "bundle.tar.gz"),
	})
	require.NoError(t, err, "%s export", owner.cmd.Name())
	_, err = owner.cmd.DeleteBundle(ctx, DeleteBundleOptions{ID: owner.bundle})
	require.NoError(t, err, "%s delete", owner.cmd.Name())

	_, err = other.cmd.ImportBundle(ctx, ImportBundleOptions{ArchivePath: exported.ArchivePath})
	assert.Error(t, err, "%s import of another tenant's package", other.cmd.Name())
	imported, err := owner.cmd.ImportBundle(ctx, ImportBundleOptions{ArchivePath: exported.ArchivePath})
	require.NoError(t, err, "%s import of its own package", owner.cmd.Name())
	require.Equal(t, owner.bundle, imported.Bundle.ID)
}

// answerTime matches the time a REST error body and a CLI log line carry.
var answerTime = regexp.MustCompile(`\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}[^\s"]*`)

// answerClass returns the error class a transport answered with. The CLI prints
// the class in its text, and an answer that states none is Unknown.
func answerClass(err error) codes.Code {
	var restErr *RESTAdapterError
	var quicErr ErrQUICVTPMRequestFailed
	var mcpErr ErrMCPVTPMToolCallFailed
	var cliErr *CLIAdapterError
	switch {
	case errors.As(err, &restErr):
		if restErr.StatusCode == http.StatusNotFound {
			return codes.NotFound
		}
	case errors.As(err, &quicErr):
		if quicErr.Status == QUICStatusNotFoundVTPM {
			return codes.NotFound
		}
	case errors.As(err, &mcpErr):
		return mcpwire.ClassForCode(mcpErr.Code)
	case errors.As(err, &cliErr):
		// The CLI has no verb that reads one template: its adapter looks for
		// the template in the list.
		if strings.Contains(cliErr.Output, "code = NotFound") || strings.HasPrefix(cliErr.Message, "template not found") {
			return codes.NotFound
		}
	}
	return status.Code(err)
}

// requireAnsweredAsUnknown requires call to refuse othersID as not found, with
// the answer it gives for an ID nobody holds.
func requireAnsweredAsUnknown(t *testing.T, verb string, call func(id string) error, othersID string) {
	t.Helper()
	unknownID := GenerateUniqueBundleID("two-tenants-unknown")
	answer := func(id string) string {
		err := call(id)
		require.Error(t, err, "%s of %s", verb, id)
		require.Equal(t, codes.NotFound, answerClass(err), "%s of %s: %v", verb, id, err)
		return answerTime.ReplaceAllString(strings.ReplaceAll(err.Error(), id, "ID"), "TIME")
	}
	require.Equal(t, answer(unknownID), answer(othersID), verb)
}
