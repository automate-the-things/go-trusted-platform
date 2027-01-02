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

package webservice

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	cryptoclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/crypto"
	dekclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/dek"
	kmsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/kms"
	secretsclient "github.com/jeremyhahn/go-quicbaas/sdk/go/client/secrets"
	xkmssdk "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms"
	trustedca "github.com/jeremyhahn/go-quicbaas/sdk/go/xkms/acme"
	grpcapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/grpc"
	restapi "github.com/jeremyhahn/go-trusted-platform/pkg/api/rest"
	devicepkg "github.com/jeremyhahn/go-trusted-platform/pkg/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/dns"
	"github.com/jeremyhahn/go-trusted-platform/pkg/health"
	"github.com/jeremyhahn/go-trusted-platform/pkg/provisioning/configdelivery"
	"github.com/jeremyhahn/go-trusted-platform/pkg/vtpm"
	v1 "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/adminclaim"
	bmcwebsvc "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/bmc"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/device"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/jwt"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/middleware"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/response"
	restattestation "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/attestation"
	restgateway "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/gateway"
	restiam "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/iam"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/platform"
	restregistry "github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/rest/registry"
	"github.com/jeremyhahn/go-trusted-platform/pkg/webservice/v1/webauthn"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	sdktransport "github.com/jeremyhahn/go-trusted-platform/sdk/go/transport"
)

// newFullListener builds the routes of a full listener that has no service
// behind its API, the way Run builds them, with home as its home directory.
func newFullListener(t *testing.T, cfg *v1.Config) *WebServerV1 {
	t.Helper()
	server := newSurfaceServer(t, cfg, bareRegistry{})
	require.NoError(t, server.buildRoutes())
	return server
}

// writeFiles writes files, named by their path below dir.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
}

// bareRegistry is the registry of a node with no service configured: every
// route group that needs a service is skipped.
type bareRegistry struct{}

var _ v1.RestHandlerRegistry = bareRegistry{}

type refusingTokenHandler struct{ jwt.TokenHandler }

func (refusingTokenHandler) GenerateToken(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusUnauthorized)
}

func (refusingTokenHandler) RefreshToken(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusUnauthorized)
}

func (refusingTokenHandler) Verify(w http.ResponseWriter, _ *http.Request, _ http.HandlerFunc) {
	w.WriteHeader(http.StatusUnauthorized)
}

func (bareRegistry) ACMERestService() trustedca.ACMERestServicer                   { return nil }
func (bareRegistry) AttestationServiceServer() platformv1.AttestationServiceServer { return nil }
func (bareRegistry) CAServiceServer() platformv1.CAServiceServer                   { return nil }
func (bareRegistry) ComputeServiceServer() platformv1.ComputeServiceServer         { return nil }
func (bareRegistry) DeviceServiceServer() platformv1.DeviceServiceServer           { return nil }
func (bareRegistry) DeviceRestHandler() device.RestHandler                         { return nil }
func (bareRegistry) DeviceBootHandler() device.BootHandler                         { return nil }
func (bareRegistry) ConfigDeliveryHandler() configdelivery.RestHandler             { return nil }
func (bareRegistry) DeviceService() devicepkg.DeviceService                        { return nil }
func (bareRegistry) DNSService() dns.DNSService                                    { return nil }
func (bareRegistry) DNSServiceServer() platformv1.DNSServiceServer                 { return nil }
func (bareRegistry) EABServiceServer() platformv1.EABServiceServer                 { return nil }
func (bareRegistry) EmbeddedAdapter() sdktransport.Adapter                         { return nil }
func (bareRegistry) GatewayServiceServer() platformv1.GatewayServiceServer         { return nil }
func (bareRegistry) IAMClients() (restiam.IAMClient, restiam.PEPClient)            { return nil, nil }
func (bareRegistry) IAMTokenVerifier() restiam.TokenVerifier                       { return nil }
func (bareRegistry) IDevIDServiceServer() platformv1.IDevIDServiceServer           { return nil }
func (bareRegistry) InvitationServiceServer() platformv1.InvitationServiceServer   { return nil }
func (bareRegistry) JSONWebTokenHandler() jwt.TokenHandler                         { return refusingTokenHandler{} }
func (bareRegistry) PlatformTokenMiddleware() middleware.AuthMiddleware            { return nil }
func (bareRegistry) KMSSDKClients() (kmsclient.Client, cryptoclient.Client, dekclient.Client, secretsclient.Client) {
	return nil, nil, nil, nil
}
func (bareRegistry) MTLSMiddleware() middleware.MTLSMiddleware              { return nil }
func (bareRegistry) OverlayServiceServer() platformv1.OverlayServiceServer  { return nil }
func (bareRegistry) PlatformRestRouter() *platform.PlatformRouter           { return nil }
func (bareRegistry) PXEServiceServer() platformv1.PXEServiceServer          { return nil }
func (bareRegistry) PXEWebhookEnabled() bool                                { return false }
func (bareRegistry) PXEWebhookSecret() string                               { return "" }
func (bareRegistry) NTPServiceServer() platformv1.NTPServiceServer          { return nil }
func (bareRegistry) VPNServiceServer() platformv1.VPNServiceServer          { return nil }
func (bareRegistry) BMCRestHandler() bmcwebsvc.RestHandler                  { return nil }
func (bareRegistry) ProxyServiceServer() platformv1.ProxyServiceServer      { return nil }
func (bareRegistry) AppServiceServers() restapi.AppServiceServers           { return restapi.AppServiceServers{} }
func (bareRegistry) RegistryService() grpcapi.RegistryService               { return nil }
func (bareRegistry) OCIDistBackend() restregistry.OCIDistBackend            { return nil }
func (bareRegistry) HealthRegistry() health.Registry                        { return nil }
func (bareRegistry) AttestationEventReader() restattestation.EventReader    { return nil }
func (bareRegistry) AttestationReporting() *restattestation.Reporting       { return nil }
func (bareRegistry) AttestationVerdicts() restattestation.VerdictPoller     { return nil }
func (bareRegistry) GatewayVPNLeases() restgateway.VPNLeaseSink             { return nil }
func (bareRegistry) SDNService() platformv1.SDNServiceServer                { return nil }
func (bareRegistry) TenantServiceServer() platformv1.TenantServiceServer    { return nil }
func (bareRegistry) TPM() xkmssdk.TrustedPlatformModule                     { return nil }
func (bareRegistry) TPMServiceServer() platformv1.TPMServiceServer          { return nil }
func (bareRegistry) VTPMService() vtpm.VTPMService                          { return nil }
func (bareRegistry) WebAuthnRestService() webauthn.RestHandler              { return nil }
func (bareRegistry) DeviceTemplateService() devicepkg.DeviceTemplateService { return nil }
func (bareRegistry) DeviceProfileService() devicepkg.DeviceProfileService   { return nil }
func (bareRegistry) SwitchService() device.SwitchServiceProvider            { return nil }
func (bareRegistry) TenantID() string                                       { return "" }
func (bareRegistry) AdminClaimRestHandler() *adminclaim.RestHandler         { return nil }
func (bareRegistry) GatewayControlPlane() (restgateway.GatewayStateStore, restgateway.DesiredConfigSource) {
	return nil, nil
}

func (bareRegistry) ResponseWriter() response.HttpWriter {
	return response.NewResponseWriter(newTestLogger(), nil)
}
