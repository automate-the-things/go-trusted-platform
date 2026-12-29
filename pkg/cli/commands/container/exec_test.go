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

package container

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

func (f *fakeComputeServer) ExecContainer(_ context.Context, req *platformv1.ExecContainerRequest) (*platformv1.ExecContainerResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.execReq = req
	f.lastID = req.GetId()
	if f.err != nil {
		return nil, f.err
	}
	return f.execResp, nil
}

// execute runs the exec verb as cobra does and returns what it wrote to
// standard output and to standard error.
func execute(t *testing.T, flags *cli.CommonFlags, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	r, w, pipeErr := os.Pipe()
	require.NoError(t, pipeErr)

	read := make(chan []byte, 1)
	go func() {
		data, readErr := io.ReadAll(r)
		assert.NoError(t, readErr)
		read <- data
	}()

	orig := os.Stderr
	os.Stderr = w
	stdout, err = runCaptured(t, func() error {
		cmd := newExecCommand(func() *cli.CommonFlags { return flags })
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		cmd.SetArgs(args)
		return cmd.Execute()
	})
	os.Stderr = orig

	require.NoError(t, w.Close())
	data := <-read
	require.NoError(t, r.Close())
	return stdout, string(data), err
}

func TestRunExec_ExitStatusIsTheCommands(t *testing.T) {
	for _, format := range []cli.OutputFormat{cli.OutputFormatTable, cli.OutputFormatJSON, cli.OutputFormatYAML} {
		for _, code := range []int32{0, 1, 3, 127} {
			srv := &fakeComputeServer{execResp: &platformv1.ExecContainerResponse{
				Status:   &platformv1.Status{Success: code == 0, Message: "container exec completed"},
				ExitCode: code,
			}}
			_, stderr, err := execute(t, computeFlags(startComputeServer(t, srv), format), "c-964", "--", "false")

			var report bytes.Buffer
			assert.Equal(t, int(code), cli.ReportError(&report, err), "%s", format)
			assert.Empty(t, report.String(), "the command's status is not described as a failure of the verb")
			assert.Empty(t, stderr)
			if code == 0 {
				assert.NoError(t, err)
				continue
			}
			var exited ErrExecExited
			require.ErrorAs(t, err, &exited)
			assert.Equal(t, ErrExecExited{ID: "c-964", Code: int(code)}, exited)
		}
	}
}

func TestRunExec_OutputStreamsKeptApart(t *testing.T) {
	srv := &fakeComputeServer{execResp: &platformv1.ExecContainerResponse{
		ExitCode: 2,
		Stdout:   []byte("to out\x00\xff"),
		Stderr:   []byte("to err\n"),
	}}
	sock := startComputeServer(t, srv)

	stdout, stderr, err := execute(t, computeFlags(sock, cli.OutputFormatTable), "c-964", "--", "ls")
	require.Error(t, err)
	assert.Equal(t, "to out\x00\xff", stdout, "the bytes are the command's, with nothing added")
	assert.Equal(t, "to err\n", stderr)

	srv.execResp = &platformv1.ExecContainerResponse{ExitCode: 2, Stdout: []byte("out\n"), Stderr: []byte("err\n")}
	want := containerExecResult{ContainerID: "c-964", ExitCode: 2, Stdout: "out\n", Stderr: "err\n"}

	stdout, stderr, err = execute(t, computeFlags(sock, cli.OutputFormatJSON), "c-964", "--", "ls")
	require.Error(t, err)
	assert.Empty(t, stderr)
	var got containerExecResult
	require.NoError(t, json.Unmarshal([]byte(stdout), &got))
	assert.Equal(t, want, got)

	stdout, _, err = execute(t, computeFlags(sock, cli.OutputFormatYAML), "c-964", "--", "ls")
	require.Error(t, err)
	got = containerExecResult{}
	require.NoError(t, yaml.Unmarshal([]byte(stdout), &got))
	assert.Equal(t, want, got)
}

func TestRunExec_SendsTheCommandAsGiven(t *testing.T) {
	srv := &fakeComputeServer{execResp: &platformv1.ExecContainerResponse{}}
	flags := computeFlags(startComputeServer(t, srv), cli.OutputFormatTable)

	_, _, err := execute(t, flags, "c-964", "--env", "A=1,2", "--env", "B=x=y", "--workdir", "/srv",
		"--", "sh", "-c", "echo $A", "--env", "C=3")
	require.NoError(t, err)

	assert.Equal(t, "c-964", srv.execReq.GetId())
	assert.Equal(t, []string{"sh", "-c", "echo $A", "--env", "C=3"}, srv.execReq.GetCommand())
	assert.Equal(t, "/srv", srv.execReq.GetWorkingDir())
	assert.False(t, srv.execReq.GetTty())
	require.Len(t, srv.execReq.GetEnv(), 2)
	assert.Equal(t, "A", srv.execReq.GetEnv()[0].GetName())
	assert.Equal(t, "1,2", srv.execReq.GetEnv()[0].GetValue(), "a comma does not split a value")
	assert.Equal(t, "B", srv.execReq.GetEnv()[1].GetName())
	assert.Equal(t, "x=y", srv.execReq.GetEnv()[1].GetValue())
}

func TestRunExec_Refused(t *testing.T) {
	srv := &fakeComputeServer{execResp: &platformv1.ExecContainerResponse{}}
	sock := startComputeServer(t, srv)

	tests := []struct {
		name   string
		format cli.OutputFormat
		args   []string
		target any
	}{
		{"no command", cli.OutputFormatTable, []string{"c-964"}, &ErrExecUsage{}},
		{"no command after the dashes", cli.OutputFormatTable, []string{"c-964", "--"}, &ErrExecUsage{}},
		{"no dashes", cli.OutputFormatTable, []string{"c-964", "ls"}, &ErrExecUsage{}},
		{"no container", cli.OutputFormatTable, []string{"--", "ls"}, &ErrExecUsage{}},
		{"two containers", cli.OutputFormatTable, []string{"c-964", "c-965", "--", "ls"}, &ErrExecUsage{}},
		{"empty container", cli.OutputFormatTable, []string{"", "--", "ls"}, &ErrInvalidContainerConfig{}},
		{"bad env", cli.OutputFormatTable, []string{"c-964", "--env", "A", "--", "ls"}, &ErrInvalidEnvVar{}},
		{"unknown format", cli.OutputFormat("xml"), []string{"c-964", "--", "ls"}, &cli.ErrInvalidOutputFormat{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := execute(t, computeFlags(sock, tt.format), tt.args...)
			require.ErrorAs(t, err, tt.target)
			assert.Equal(t, cli.ExitGenericFailure, cli.ExitCode(err))
			assert.Nil(t, srv.execReq, "nothing ran in the container")
		})
	}

	srv.err = errDaemon
	stdout, _, err := execute(t, computeFlags(sock, cli.OutputFormatTable), "c-964", "--", "ls")
	var opErr ErrContainerOperationFailed
	require.ErrorAs(t, err, &opErr)
	assert.Equal(t, "exec", opErr.Operation)
	assert.ErrorContains(t, err, "daemon refused")
	assert.Empty(t, stdout)
}
