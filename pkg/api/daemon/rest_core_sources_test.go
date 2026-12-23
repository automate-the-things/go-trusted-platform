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

package daemon

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

type (
	coreSourceAuthFactorPEP struct{ restapi.AuthFactorPEP }
	coreSourceZones         struct{ gateway.ZoneService }
	coreSourceDirectory     struct{ restapi.AuthFactorDirectory }
)

// fullRESTCoreSources sets every source: the golden's, plus the ones the
// golden leaves out.
func fullRESTCoreSources(t *testing.T) restCoreSources {
	t.Helper()
	src := daemonRESTCoreSources(t)
	iam := newMemIAM()
	src.AppServices = restapi.AppServiceServers{
		Cache:         platformv1.UnimplementedCacheServiceServer{},
		Scheduler:     platformv1.UnimplementedSchedulerServiceServer{},
		Messaging:     platformv1.UnimplementedMessagingServiceServer{},
		ObjectStorage: platformv1.UnimplementedObjectStorageServiceServer{},
	}
	src.AuthFactorPEP = coreSourceAuthFactorPEP{}
	src.IAM = restiam.NewQuicBaaSIAMAdapter(iam)
	src.IAMPEP = restiam.NewQuicBaaSPEPAdapter(iam.PEP())
	src.IAMTokens = &IAMTokenService{}
	src.AuthFactorDirectory = coreSourceDirectory{}
	src.Zones = coreSourceZones{}
	src.Cluster = platformv1.UnimplementedClusterServiceServer{}
	src.TenantServer = NewTenantGRPCServer()
	return src
}

// isUnset reports whether a RESTCoreRoutes field carries nothing: a true nil
// interface or pointer, an empty slice, or a zero struct.
func isUnset(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Interface, reflect.Pointer:
		return v.IsNil()
	case reflect.Slice:
		return v.Len() == 0
	default:
		return v.IsZero()
	}
}

func TestNewRESTCoreRoutes_EverySourceMounts(t *testing.T) {
	// Fields no source sets, each with the reason.
	unsetByDesign := map[string]string{}

	core := newRESTCoreRoutes(fullRESTCoreSources(t))
	v := reflect.ValueOf(*core)
	for i := range v.NumField() {
		name := v.Type().Field(i).Name
		if _, ok := unsetByDesign[name]; ok {
			continue
		}
		assert.False(t, isUnset(v.Field(i)), "RESTCoreRoutes.%s is unset with every source set", name)
	}
}

func TestNewRESTCoreRoutes_NilSourceSkipsGroup(t *testing.T) {
	tests := []struct {
		group  string
		clear  func(*restCoreSources)
		fields []string
	}{
		{"NTP", func(s *restCoreSources) { s.NTP = nil }, []string{"NTP"}},
		{"Compute", func(s *restCoreSources) { s.Compute = nil }, []string{"Compute"}},
		{"Reporting", func(s *restCoreSources) { s.Reporting = nil }, []string{"Reporting"}},
		{"DeviceAttest", func(s *restCoreSources) { s.DeviceAttest = nil }, []string{"DeviceAttest"}},
		{"AuthFactorPEP", func(s *restCoreSources) { s.AuthFactorPEP = nil }, []string{"AuthFactorPEP"}},
		{"KMS", func(s *restCoreSources) { s.KMS = nil }, []string{"KMS"}},
		{"IAM", func(s *restCoreSources) { s.IAM = nil }, []string{"IAM", "IAMPEP", "IAMTokens", "AuthFactorDirectory"}},
		{"AuthFactorDirectory", func(s *restCoreSources) { s.AuthFactorDirectory = nil }, []string{"AuthFactorDirectory"}},
		{"IAMPEP", func(s *restCoreSources) { s.IAMPEP = nil }, []string{"IAMPEP"}},
		{"TenantManager", func(s *restCoreSources) { s.TenantManager = nil }, []string{"TenantManager", "TenantOptions"}},
		{"TenantServer", func(s *restCoreSources) { s.TenantServer = nil }, []string{"TenantOptions"}},
		{"Overlay", func(s *restCoreSources) { s.Overlay = nil }, []string{"Overlay"}},
		{"Proxy", func(s *restCoreSources) { s.Proxy = nil }, []string{"Proxy"}},
		{"Ceremony", func(s *restCoreSources) { s.Ceremony = nil }, []string{"Ceremony"}},
		{"PIV", func(s *restCoreSources) { s.PIV = nil }, []string{"PIV"}},
		{"LUKS", func(s *restCoreSources) { s.LUKS = nil }, []string{"LUKS"}},
		{"FIDO2", func(s *restCoreSources) { s.FIDO2 = nil }, []string{"FIDO2"}},
	}
	for _, tt := range tests {
		t.Run(tt.group, func(t *testing.T) {
			src := fullRESTCoreSources(t)
			tt.clear(&src)
			v := reflect.ValueOf(*newRESTCoreRoutes(src))
			cleared := map[string]bool{}
			for _, name := range tt.fields {
				cleared[name] = true
				f := v.FieldByName(name)
				require.True(t, f.IsValid(), "RESTCoreRoutes has no field %s", name)
				assert.True(t, isUnset(f), "a nil %s source left RESTCoreRoutes.%s set", tt.group, name)
			}
			for i := range v.NumField() {
				name := v.Type().Field(i).Name
				if !cleared[name] {
					assert.False(t, isUnset(v.Field(i)), "a nil %s source cleared RESTCoreRoutes.%s", tt.group, name)
				}
			}
		})
	}
}

// TestNew_SetsEveryRESTCoreSource keeps New passing every source: a source
// the constructor stops setting would silently skip its group.
func TestNew_SetsEveryRESTCoreSource(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "daemon.go", nil, 0)
	require.NoError(t, err)

	var lits []*ast.CompositeLit
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.CompositeLit); ok {
			if id, ok := lit.Type.(*ast.Ident); ok && id.Name == "restCoreSources" {
				lits = append(lits, lit)
			}
		}
		return true
	})
	require.Len(t, lits, 1, "daemon.go must build exactly one restCoreSources literal")

	keys := map[string]bool{}
	for _, elt := range lits[0].Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		require.True(t, ok, "the restCoreSources literal in New must be keyed")
		id, ok := kv.Key.(*ast.Ident)
		require.True(t, ok)
		keys[id.Name] = true
	}
	typ := reflect.TypeOf(restCoreSources{})
	for i := range typ.NumField() {
		name := typ.Field(i).Name
		assert.True(t, keys[name], "New does not set restCoreSources.%s", name)
	}
}
