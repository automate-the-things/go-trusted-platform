package commands

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-trusted-platform/pkg/cli"
)

func TestContextVerbs_JSONAndYAMLNeverCarryTheToken(t *testing.T) {
	getConfig := func() (*cli.Config, error) {
		return &cli.Config{CurrentContext: "prod", Contexts: []*cli.Context{
			{Name: "here", Type: cli.ContextTypeLocal, Local: &cli.LocalContext{SocketPath: "/run/platformd.sock"}},
			{Name: "prod", Type: cli.ContextTypeRemote, Protocol: "rest", Remote: &cli.RemoteContext{
				Server: "https://platform.example.com:8443", CACert: "/etc/ca.pem", ClientCert: "/etc/client.pem",
				ClientKey: "/etc/client.key", Token: "bearer-secret",
			}},
		}}, nil
	}
	const prod = `{"name":"prod","type":"remote","protocol":"rest","current":true,
		"target":"https://platform.example.com:8443","ca_cert":"/etc/ca.pem","client_cert":"/etc/client.pem","token_set":true}`
	const here = `{"name":"here","type":"local","protocol":"unix","current":false,
		"target":"/run/platformd.sock","token_set":false}`

	for format, equal := range map[cli.OutputFormat]func(assert.TestingT, string, string, ...any) bool{
		cli.OutputFormatJSON: assert.JSONEq,
		cli.OutputFormatYAML: assert.YAMLEq,
	} {
		getFlags := func() *cli.CommonFlags { return &cli.CommonFlags{OutputFormat: format} }

		out, err := runCommand(t, NewContextCommand(getConfig, getFlags), "list")
		require.NoError(t, err)
		equal(t, "["+here+","+prod+"]", out)
		assert.NotContains(t, out, "bearer-secret")

		out, err = runCommand(t, NewContextCommand(getConfig, getFlags), "current")
		require.NoError(t, err)
		equal(t, prod, out)
		assert.NotContains(t, out, "bearer-secret")
	}
}
