package gateway

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-trusted-platform/pkg/sdn/gateway/services/edge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// passingEdgeVerifier is the control plane's attestation verbs returning a
// verified verdict.
type passingEdgeVerifier struct{}

func (passingEdgeVerifier) Challenge(context.Context, uint64) (edge.Challenge, error) {
	return edge.Challenge{ID: "ch", Nonce: []byte("n")}, nil
}

func (passingEdgeVerifier) Attest(context.Context, uint64, string, []byte) (edge.Verdict, error) {
	return edge.Verdict{Verified: true}, nil
}

// freeTCPAddress returns a loopback address with a port nothing listens on.
func freeTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	address := listener.Addr().String()
	require.NoError(t, listener.Close())
	return address
}

func edgeTestConfig(t *testing.T, id string, verifier edge.Verifier) *GatewayConfig {
	t.Helper()
	cfg := baseGatewayConfig(id)
	cfg.Edge = &EdgeConfig{Enabled: true, Listen: freeTCPAddress(t), MaxDevices: 4, MaxServices: 4}
	cfg.Host = &HostRuntime{EdgeVerifier: verifier}
	return cfg
}

func TestBuildEdge_WithoutAVerifierIsRuntimeMissing(t *testing.T) {
	cfg := edgeTestConfig(t, "edge-no-verifier", nil)
	_, err := buildEdge(&Gateway{config: cfg})
	var missing *ErrRuntimeMissing
	require.True(t, errors.As(err, &missing), "got %v", err)
	assert.Equal(t, ServiceEdge, missing.Service)
}

func TestEdgeConfig_P2PIsRefused(t *testing.T) {
	valid := func() *EdgeConfig {
		return &EdgeConfig{Enabled: true, Listen: "10.0.5.1:9443", MaxDevices: 10, MaxServices: 10}
	}
	require.NoError(t, valid().Validate())

	for name, mutate := range map[string]func(*EdgeConfig){
		"p2p":                 func(c *EdgeConfig) { c.P2PEnabled = true },
		"service discovery":   func(c *EdgeConfig) { c.ServiceDiscoveryEnabled = true },
		"no listen":           func(c *EdgeConfig) { c.Listen = "" },
		"listen without port": func(c *EdgeConfig) { c.Listen = "10.0.5.1" },
		"listen port zero":    func(c *EdgeConfig) { c.Listen = "10.0.5.1:0" },
		"listen bad port":     func(c *EdgeConfig) { c.Listen = "10.0.5.1:70000" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := valid()
			mutate(cfg)
			assert.ErrorIs(t, cfg.Validate(), ErrConfigurationInvalid)
		})
	}
	assert.NoError(t, (&EdgeConfig{Enabled: false, P2PEnabled: true}).Validate(), "a disabled section is not checked")
}

func TestGateway_EdgeSectionAdmitsThroughTheVerifier(t *testing.T) {
	cfg := edgeTestConfig(t, "edge-running", passingEdgeVerifier{})
	gw, err := NewGateway(cfg)
	require.NoError(t, err)
	gw.SetNodeMetrics(validNodeMetrics())
	require.NoError(t, gw.Start(context.Background()))
	t.Cleanup(func() { _ = gw.Stop(context.Background()) })
	assert.Contains(t, gw.ActiveServices(), ServiceEdge)

	conn, err := net.Dial("tcp", cfg.Edge.Listen)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	reader := bufio.NewReader(conn)
	_, err = conn.Write([]byte(`{"device_id":42}` + "\n"))
	require.NoError(t, err)
	_, err = reader.ReadBytes('\n')
	require.NoError(t, err)
	_, err = conn.Write([]byte(`{"evidence":"ZQ=="}` + "\n"))
	require.NoError(t, err)
	line, err := reader.ReadBytes('\n')
	require.NoError(t, err)
	var result edge.Result
	require.NoError(t, json.Unmarshal(line, &result))
	assert.True(t, result.Admitted, result.Reason)
}

func TestEdgeBackend_ActiveFollowsTheService(t *testing.T) {
	cfg := edgeTestConfig(t, "edge-active", passingEdgeVerifier{})
	built, err := buildEdge(&Gateway{config: cfg})
	require.NoError(t, err)
	backend := built.(*edgeBackend)

	assert.False(t, backend.Active(), "never active before the listener binds")
	require.NoError(t, backend.Start(context.Background()))
	assert.True(t, backend.Active())
	assert.True(t, backend.Healthy())

	// A second section on the same address cannot bind: a typed start error.
	again, err := buildEdge(&Gateway{config: cfg})
	require.NoError(t, err)
	var listen *edge.ErrListen
	require.ErrorAs(t, again.Start(context.Background()), &listen)
	assert.False(t, again.Active())

	require.NoError(t, backend.Stop(context.Background()))
	assert.False(t, backend.Active())
	require.NoError(t, backend.Stop(context.Background()), "stopping a stopped section is a no-op")
}
