package container

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

// TestRunCreate_RefusesACPULimitTheRequestCannotCarry checks that a CPU limit
// that is not a whole number in the range of the request's field is refused,
// not cut to another limit, and that no container is created.
func TestRunCreate_RefusesACPULimitTheRequestCannotCarry(t *testing.T) {
	for _, spec := range []string{"0.5", "1.5", "0.001", "NaN", "Inf", "4294967296", "1e30"} {
		t.Run(spec, func(t *testing.T) {
			srv := &fakeComputeServer{container: runningContainer()}
			sock := startComputeServer(t, srv)
			opts := &createOptions{name: "web", image: "nginx:1", cpu: spec}

			_, err := runCaptured(t, func() error { return runCreate(computeFlags(sock, cli.OutputFormatJSON), opts) })

			var cfgErr ErrInvalidContainerConfig
			require.ErrorAs(t, err, &cfgErr)
			assert.Equal(t, "cpu", cfgErr.Field)
			assert.Contains(t, err.Error(), spec)
			assert.Nil(t, srv.createReq, "no container is created")
		})
	}
}

// TestRunCreate_SendsAWholeCPULimit checks the limit sent for whole numbers,
// written with or without decimals.
func TestRunCreate_SendsAWholeCPULimit(t *testing.T) {
	for spec, want := range map[string]uint32{"": 0, "0": 0, "1": 1, "2.00": 2, "4294967295": 4294967295} {
		t.Run("cpu "+spec, func(t *testing.T) {
			srv := &fakeComputeServer{container: runningContainer()}
			sock := startComputeServer(t, srv)
			opts := &createOptions{name: "web", image: "nginx:1", cpu: spec}

			_, err := runCaptured(t, func() error { return runCreate(computeFlags(sock, cli.OutputFormatJSON), opts) })
			require.NoError(t, err)
			assert.Equal(t, want, srv.createReq.GetConfig().GetResources().GetMaxCpus())
		})
	}
}

// TestCreateCommand_HelpShowsAWholeCPULimit checks that the help shows no
// limit the command refuses.
func TestCreateCommand_HelpShowsAWholeCPULimit(t *testing.T) {
	cmd := newCreateCommand(func() *cli.CommonFlags { return &cli.CommonFlags{} })
	assert.NotContains(t, cmd.Long, "--cpu 0.5")
	assert.Contains(t, cmd.Flags().Lookup("cpu").Usage, "whole")
}
