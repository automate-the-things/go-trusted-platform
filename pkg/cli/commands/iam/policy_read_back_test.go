package iam

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
	platformv1 "github.com/jeremyhahn/go-trusted-platform/sdk/go/gen"
)

// readBackDocument is a policy document no layer may touch on a read: a
// comment line, a blank line, uneven spaces, a trailing space, a non-ASCII
// letter and no newline at the end. Tests compare its bytes, never parsed
// YAML.
const readBackDocument = "# read-back fixture: kept byte for byte\n\nspec:\n  rules:\n    -   name: café \n        effect:   allow\n        actions: [\"iam:get\"]"

// readBackOtherDocument is a second, different document, so a list shows
// that each policy keeps its own.
const readBackOtherDocument = "# other\nspec:\n   rules: []\t"

// readBackIAMServer is an in-process PlatformIAMService that answers policy
// reads with the documents it holds, in the order given.
type readBackIAMServer struct {
	platformv1.UnimplementedPlatformIAMServiceServer
	policies []*platformv1.IAMPolicy
}

func (s *readBackIAMServer) GetPolicy(_ context.Context, req *platformv1.GetIAMPolicyRequest) (*platformv1.IAMPolicyResponse, error) {
	for _, p := range s.policies {
		if p.GetName() == req.GetPolicyName() {
			return &platformv1.IAMPolicyResponse{Policy: p, Timestamp: timestamppb.Now()}, nil
		}
	}
	return nil, status.Errorf(codes.NotFound, "policy %q not found", req.GetPolicyName())
}

func (s *readBackIAMServer) ListPolicies(context.Context, *platformv1.ListIAMPoliciesRequest) (*platformv1.ListIAMPoliciesResponse, error) {
	return &platformv1.ListIAMPoliciesResponse{Policies: s.policies}, nil
}

func readBackPolicy(name, doc string) *platformv1.IAMPolicy {
	p := &platformv1.IAMPolicy{Name: name, TenantId: "t1", CreatedAt: timestamppb.Now()}
	if doc != "" {
		p.SpecYaml = []byte(doc)
	}
	return p
}

// readBackStart serves srv on a unix socket and returns flags that reach it.
func readBackStart(t *testing.T, srv *readBackIAMServer) func(cli.OutputFormat) *cli.CommonFlags {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "platformd.sock")
	lis, err := net.Listen("unix", sock)
	require.NoError(t, err)
	gs := grpc.NewServer()
	platformv1.RegisterPlatformIAMServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(gs.Stop)

	return func(format cli.OutputFormat) *cli.CommonFlags {
		return &cli.CommonFlags{
			OutputFormat: format,
			NoColor:      true,
			GetContext: func() (*cli.Context, error) {
				return &cli.Context{Name: "test", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: sock}}, nil
			},
		}
	}
}

// TestPolicyReadBack_CLI holds that a policy document read through the CLI
// is byte for byte the one the daemon returned. The JSON output carries the
// document as spec_yaml, a []byte field, so it travels base64 and decodes
// back to the same bytes. The list table does not print documents; the list
// is checked on its JSON output only.
func TestPolicyReadBack_CLI(t *testing.T) {
	t.Run("get", func(t *testing.T) {
		flags := readBackStart(t, &readBackIAMServer{policies: []*platformv1.IAMPolicy{
			readBackPolicy("kept", readBackDocument),
			readBackPolicy("empty", ""),
		}})

		out, err := captureStdout(t, func() error { return runPolicyGet(flags(cli.OutputFormatTable), "t1", "kept") })
		require.NoError(t, err)
		assert.True(t, strings.HasSuffix(out, "\n"+readBackDocument+"\n"),
			"the table prints the document unchanged, on its own lines: %q", out)

		out, err = captureStdout(t, func() error { return runPolicyGet(flags(cli.OutputFormatTable), "t1", "empty") })
		require.NoError(t, err)
		assert.NotContains(t, out, "Policy Spec", "an empty document prints no spec section")

		for name, want := range map[string]string{"kept": readBackDocument, "empty": ""} {
			out, err := captureStdout(t, func() error { return runPolicyGet(flags(cli.OutputFormatJSON), "t1", name) })
			require.NoError(t, err, name)
			var got struct {
				Name     string `json:"name"`
				SpecYAML []byte `json:"spec_yaml"`
			}
			require.NoError(t, json.Unmarshal([]byte(out), &got), out)
			assert.Equal(t, name, got.Name)
			assert.Equal(t, want, string(got.SpecYAML), "%s: the document is the daemon's, byte for byte", name)
		}
	})

	t.Run("list", func(t *testing.T) {
		flags := readBackStart(t, &readBackIAMServer{policies: []*platformv1.IAMPolicy{
			readBackPolicy("beta", readBackOtherDocument),
			readBackPolicy("alpha", readBackDocument),
		}})

		out, err := captureStdout(t, func() error { return runPolicyList(flags(cli.OutputFormatJSON), "t1", 1, 10) })
		require.NoError(t, err)
		var body struct {
			Policies []struct {
				Name     string `json:"name"`
				SpecYAML []byte `json:"spec_yaml"`
			} `json:"policies"`
		}
		require.NoError(t, json.Unmarshal([]byte(out), &body), out)
		got := map[string][]byte{}
		for _, p := range body.Policies {
			got[p.Name] = p.SpecYAML
		}
		assert.Equal(t, map[string][]byte{
			"alpha": []byte(readBackDocument),
			"beta":  []byte(readBackOtherDocument),
		}, got, "each policy keeps its own document, byte for byte")
	})
}
