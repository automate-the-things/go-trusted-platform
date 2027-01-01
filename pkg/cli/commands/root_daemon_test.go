package commands

import (
	"context"
	"errors"
	"io"
	"os"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
	"github.com/jeremyhahn/go-trusted-platform/sdk/go/transport/embedded"
)

// errDaemonRefused is the failure the fake daemon returns when told to fail.
var errDaemonRefused = errors.New("daemon refused the request")

// recordingDaemon is an in-process PlatformDaemon that records every
// request the CLI sends and answers with fixed data, or with err when set.
type recordingDaemon struct {
	platformv1.UnimplementedPlatformDaemonServer

	err error

	getConfig     *platformv1.GetConfigRequest
	updateConfig  *platformv1.UpdateConfigRequest
	reloaded      bool
	serviceStatus *platformv1.GetServiceStatusRequest
	health        *platformv1.GetHealthRequest
}

func (d *recordingDaemon) GetConfig(_ context.Context, req *platformv1.GetConfigRequest) (*platformv1.GetConfigResponse, error) {
	d.getConfig = req
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.GetConfigResponse{Sections: []*platformv1.ConfigSection{
		{Section: "tpm", Values: map[string]string{"device": "/dev/tpmrm0"}},
	}}, nil
}

func (d *recordingDaemon) UpdateConfig(_ context.Context, req *platformv1.UpdateConfigRequest) (*platformv1.UpdateConfigResponse, error) {
	d.updateConfig = req
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.UpdateConfigResponse{}, nil
}

func (d *recordingDaemon) ReloadConfig(_ context.Context, _ *platformv1.ReloadConfigRequest) (*platformv1.ReloadConfigResponse, error) {
	d.reloaded = true
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.ReloadConfigResponse{ReloadedSections: []string{"tpm", "dns"}}, nil
}

func (d *recordingDaemon) ListServices(_ context.Context, _ *platformv1.ListServicesRequest) (*platformv1.ListServicesResponse, error) {
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.ListServicesResponse{Services: []*platformv1.ServiceInfo{testServiceInfo()}}, nil
}

func (d *recordingDaemon) GetServiceStatus(_ context.Context, req *platformv1.GetServiceStatusRequest) (*platformv1.GetServiceStatusResponse, error) {
	d.serviceStatus = req
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.GetServiceStatusResponse{Service: testServiceInfo()}, nil
}

func (d *recordingDaemon) GetStatus(_ context.Context, _ *platformv1.GetStatusRequest) (*platformv1.GetStatusResponse, error) {
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.GetStatusResponse{Services: []*platformv1.ServiceInfo{testServiceInfo()}}, nil
}

func (d *recordingDaemon) GetHealth(_ context.Context, req *platformv1.GetHealthRequest) (*platformv1.GetHealthResponse, error) {
	d.health = req
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.GetHealthResponse{Status: platformv1.HealthStatus_HEALTH_STATUS_HEALTHY}, nil
}

func (d *recordingDaemon) GetVersion(_ context.Context, _ *platformv1.GetVersionRequest) (*platformv1.GetVersionResponse, error) {
	if d.err != nil {
		return nil, d.err
	}
	return &platformv1.GetVersionResponse{Version: "9.8.7", Components: map[string]string{"qrdb": "1.2.3"}}, nil
}

func testServiceInfo() *platformv1.ServiceInfo {
	return &platformv1.ServiceInfo{
		Type:    platformv1.ServiceType_SERVICE_TYPE_TPM,
		Name:    "tpm-service",
		Version: "4.5.6",
	}
}

// recordingHost hosts the recording daemon in-process, as an embedded
// context does.
type recordingHost struct {
	services *embedded.ServiceRegistry
	stops    int
}

func (h *recordingHost) Services() *embedded.ServiceRegistry { return h.services }

func (h *recordingHost) Stop(context.Context) error {
	h.stops++
	return nil
}

// embeddedDaemonFlags returns flags whose embedded context is served by d.
func embeddedDaemonFlags(d *recordingDaemon, format cli.OutputFormat) (func() *cli.CommonFlags, *recordingHost) {
	host := &recordingHost{services: &embedded.ServiceRegistry{Daemon: d}}
	c := &cli.Context{Name: "embedded-test", Type: cli.ContextTypeEmbedded}
	return func() *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: format,
			NoColor:      true,
			GetContext:   func() (*cli.Context, error) { return c, nil },
			StartEmbedded: func(context.Context, *cli.Context) (cli.EmbeddedHost, error) {
				return host, nil
			},
		}
	}, host
}

// captureStdout runs fn with os.Stdout redirected and returns what fn
// wrote there.
func captureStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	orig := os.Stdout
	os.Stdout = w
	done := make(chan []byte)
	go func() {
		b, rerr := io.ReadAll(r)
		if rerr != nil {
			b = append(b, []byte(rerr.Error())...)
		}
		done <- b
	}()
	runErr := fn()
	os.Stdout = orig
	require.NoError(t, w.Close())
	out := <-done
	require.NoError(t, r.Close())
	return string(out), runErr
}

// runCommand executes cmd with args and returns its stdout and error.
func runCommand(t *testing.T, cmd *cobra.Command, args ...string) (string, error) {
	t.Helper()
	cmd.SetArgs(args)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true
	return captureStdout(t, cmd.Execute)
}

type daemonCommandCase struct {
	name    string
	newCmd  func(func() *cli.CommonFlags) *cobra.Command
	args    []string
	format  cli.OutputFormat
	wantOut string
	check   func(t *testing.T, d *recordingDaemon)
}

func daemonCommandCases() []daemonCommandCase {
	return []daemonCommandCase{
		{
			name: "config get table", newCmd: NewConfigCommand, args: []string{"get", "tpm"},
			format: cli.OutputFormatTable, wantOut: "/dev/tpmrm0",
			check: func(t *testing.T, d *recordingDaemon) {
				require.NotNil(t, d.getConfig)
				assert.Equal(t, "tpm", d.getConfig.GetSection())
			},
		},
		{
			name: "config get json", newCmd: NewConfigCommand, args: []string{"get"},
			format: cli.OutputFormatJSON, wantOut: "/dev/tpmrm0",
			check: func(t *testing.T, d *recordingDaemon) {
				require.NotNil(t, d.getConfig)
				assert.Empty(t, d.getConfig.GetSection())
			},
		},
		{
			name: "config set persisted", newCmd: NewConfigCommand,
			args:   []string{"set", "dns", "port=53", "upstream=a=b", "--persist"},
			format: cli.OutputFormatTable, wantOut: "persisted",
			check: func(t *testing.T, d *recordingDaemon) {
				require.NotNil(t, d.updateConfig)
				assert.True(t, d.updateConfig.GetPersist())
				assert.Equal(t, "dns", d.updateConfig.GetSection().GetSection())
				assert.Equal(t, map[string]string{"port": "53", "upstream": "a=b"},
					d.updateConfig.GetSection().GetValues())
			},
		},
		{
			name: "config set not persisted", newCmd: NewConfigCommand,
			args:   []string{"set", "dns", "port=53"},
			format: cli.OutputFormatTable, wantOut: "not persisted",
			check: func(t *testing.T, d *recordingDaemon) {
				require.NotNil(t, d.updateConfig)
				assert.False(t, d.updateConfig.GetPersist())
			},
		},
		{
			name: "config reload", newCmd: NewConfigCommand, args: []string{"reload"},
			format: cli.OutputFormatTable, wantOut: "tpm, dns",
			check: func(t *testing.T, d *recordingDaemon) { assert.True(t, d.reloaded) },
		},
		{
			name: "service list table", newCmd: NewServiceCommand, args: []string{"list"},
			format: cli.OutputFormatTable, wantOut: "tpm-service",
		},
		{
			name: "service list json", newCmd: NewServiceCommand, args: []string{"list"},
			format: cli.OutputFormatJSON, wantOut: "tpm-service",
		},
		{
			name: "service status table", newCmd: NewServiceCommand, args: []string{"status", "tpm"},
			format: cli.OutputFormatTable, wantOut: "4.5.6",
			check: func(t *testing.T, d *recordingDaemon) {
				require.NotNil(t, d.serviceStatus)
				assert.Equal(t, platformv1.ServiceType_SERVICE_TYPE_TPM, d.serviceStatus.GetService())
			},
		},
		{
			name: "service status json", newCmd: NewServiceCommand, args: []string{"status", "tpm"},
			format: cli.OutputFormatJSON, wantOut: "tpm-service",
		},
		{
			name: "status table", newCmd: NewStatusCommand,
			format: cli.OutputFormatTable, wantOut: "tpm-service",
		},
		{
			name: "status json", newCmd: NewStatusCommand,
			format: cli.OutputFormatJSON, wantOut: "tpm-service",
		},
		{
			name: "health detailed", newCmd: NewHealthCommand, args: []string{"--detailed"},
			format: cli.OutputFormatJSON, wantOut: `"status": "HEALTHY"`,
			check: func(t *testing.T, d *recordingDaemon) {
				require.NotNil(t, d.health)
				assert.True(t, d.health.GetDetailed())
			},
		},
		{
			name: "health table", newCmd: NewHealthCommand,
			format: cli.OutputFormatTable,
			check: func(t *testing.T, d *recordingDaemon) {
				require.NotNil(t, d.health)
				assert.False(t, d.health.GetDetailed())
			},
		},
		{
			name: "version table", newCmd: NewVersionCommand,
			format: cli.OutputFormatTable, wantOut: "1.2.3",
		},
		{
			name: "version json", newCmd: NewVersionCommand,
			format: cli.OutputFormatJSON, wantOut: "9.8.7",
		},
	}
}

func TestDaemonCommands_ForwardTheRequestAndRenderTheAnswer(t *testing.T) {
	for _, tc := range daemonCommandCases() {
		t.Run(tc.name, func(t *testing.T) {
			d := &recordingDaemon{}
			getFlags, host := embeddedDaemonFlags(d, tc.format)

			out, err := runCommand(t, tc.newCmd(getFlags), tc.args...)

			require.NoError(t, err)
			assert.Contains(t, out, tc.wantOut)
			assert.Equal(t, 1, host.stops, "the embedded host is stopped when the command ends")
			if tc.check != nil {
				tc.check(t, d)
			}
		})
	}
}

func TestDaemonCommands_ReturnTheDaemonFailure(t *testing.T) {
	for _, tc := range daemonCommandCases() {
		t.Run(tc.name, func(t *testing.T) {
			d := &recordingDaemon{err: errDaemonRefused}
			getFlags, _ := embeddedDaemonFlags(d, tc.format)

			_, err := runCommand(t, tc.newCmd(getFlags), tc.args...)

			require.Error(t, err)
			assert.Contains(t, err.Error(), errDaemonRefused.Error())
		})
	}
}

func TestDaemonCommands_RejectAnUnknownOutputFormat(t *testing.T) {
	for _, tc := range daemonCommandCases() {
		if tc.format != cli.OutputFormatTable {
			continue
		}
		switch tc.name {
		case "config set persisted", "config set not persisted", "config reload":
			// set and reload print fixed messages in every format.
			continue
		}
		t.Run(tc.name, func(t *testing.T) {
			getFlags, _ := embeddedDaemonFlags(&recordingDaemon{}, cli.OutputFormat("xml"))

			_, err := runCommand(t, tc.newCmd(getFlags), tc.args...)

			var formatErr cli.ErrInvalidOutputFormat
			require.ErrorAs(t, err, &formatErr)
			assert.Equal(t, "xml", formatErr.Format)
		})
	}
}

func TestDaemonCommands_RefuseWithoutAContext(t *testing.T) {
	noContext := func() *cli.CommonFlags { return &cli.CommonFlags{OutputFormat: cli.OutputFormatTable} }
	for _, tc := range daemonCommandCases() {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runCommand(t, tc.newCmd(noContext), tc.args...)

			var noCtx cli.ErrNoContextSet
			require.ErrorAs(t, err, &noCtx)
		})
	}
}
